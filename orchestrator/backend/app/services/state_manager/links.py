from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Final, Literal
from fastapi import HTTPException, status

from ..events import _engagement_or_404

from . import _common
from ._common import CORROBORATION_LINK_KIND, DUPLICATE_LINK_KIND, ROOT_CAUSE_EFFECTS, ROOT_CAUSE_LINK_KIND, SEVERITY_RANK, _is_suppressed_workflow_status, _json_object, _json_text, _merge_object_text, _resolve_existing_finding_slug, _row_workflow_status, _serialize_finding_record

# What a root-cause link means when the caller states no effect. This module owns
# root-cause link semantics, so it owns the default too: the API request model,
# both reads below and the `finding link --effect` flag resolve to this one value.
# A default spelled out separately in each of those places is exactly how the wire
# and the CLI drifted apart, handing a UI link one meaning and a CLI link another.
# `eliminates_attack_path` says the sibling survives the root fix as a standalone
# remediation item, so a pure grouping pass keeps every verdict and costs nothing.
# `eliminates_finding` claims the root fix retires the sibling, which raises a
# claim review on every confirmed or downgraded sibling plus a
# `finding_claim_review_pending` report blocker — a price the operator asks for.
DEFAULT_ROOT_CAUSE_EFFECT: Final[Literal["eliminates_finding", "eliminates_attack_path"]] = (
    "eliminates_attack_path"
)


def _finding_link_audit_snapshot(
    link: dict[str, Any] | Any | None,
) -> dict[str, Any] | None:
    """Return the complete mutable relationship state kept in transition audit."""
    if link is None:
        return None
    snapshot = {
        "id": int(link["id"]),
        "link_kind": str(link["link_kind"]),
        "target_kind": str(link["target_kind"]),
        "target_id": link["target_id"],
        "target_ref": str(link["target_ref"] or ""),
        "notes": str(link["notes"] or ""),
        "provenance": _json_object(link["provenance_json"]),
        "retired_at": link["retired_at"],
    }
    if _is_root_cause_link(link):
        snapshot.update(_root_cause_link_metadata(dict(link)))
    return snapshot


def _active_relationship_identity(link: dict[str, Any] | Any | None) -> tuple[Any, ...] | None:
    """Identity of the active claim a verifier reviewed, excluding prose/order."""
    if link is None or link["retired_at"] is not None:
        return None
    # Root-cause grouping is the relationship the finding change policy audits.
    # Evidence, related, contradiction, duplicate-intel, and proof-run links add
    # review context without changing the vulnerability already verified.
    if not _is_root_cause_link(link):
        return None
    target_ref = str(link["target_ref"] or "")
    target_selector = (
        ("ref", target_ref)
        if target_ref
        else ("id", link["target_id"])
    )
    root_cause_effect = None
    if _is_root_cause_link(link):
        root_cause_effect = _root_cause_link_metadata(dict(link))[
            "root_cause_effect"
        ]
    return (
        str(link["link_kind"]),
        str(link["target_kind"]),
        target_selector,
        root_cause_effect,
    )


def _relationship_change(
    *,
    operation: str,
    before: dict[str, Any] | Any | None,
    after: dict[str, Any] | Any | None,
) -> dict[str, Any] | None:
    if _active_relationship_identity(before) == _active_relationship_identity(after):
        return None
    return {
        "operation": operation,
        "before": _finding_link_audit_snapshot(before),
        "after": _finding_link_audit_snapshot(after),
    }


def _relationship_collection_change(
    *,
    operation: str,
    before: list[dict[str, Any] | Any],
    after: list[dict[str, Any] | Any],
) -> dict[str, Any] | None:
    before_identity = [_active_relationship_identity(link) for link in before]
    after_identity = [_active_relationship_identity(link) for link in after]
    if before_identity == after_identity:
        return None
    return {
        "operation": operation,
        "before": [_finding_link_audit_snapshot(link) for link in before],
        "after": [_finding_link_audit_snapshot(link) for link in after],
    }


def _require_editing_dispatch(
    connection, engagement_id: int, dispatch_agent_id: str | None, *, field: str = "dispatch_agent_id"
) -> str | None:
    """The validated dispatch a finding write is attributed to, or ``None``.

    Claim-equivalence review and corroboration exclude every dispatch a
    transition names through ``metadata.dispatch_agent_id``. That exclusion is
    only worth something when the name resolves, so an attribution naming no
    dispatch in this engagement is refused rather than stored as free text.
    """
    agent_id = str(dispatch_agent_id or "").strip()
    if not agent_id:
        return None
    row = connection.execute(
        "SELECT id FROM assessment_dispatches WHERE engagement_id = ? AND agent_id = ?",
        (engagement_id, agent_id),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"{field} {agent_id!r} must name a dispatch in this engagement; pass the "
                "agent_id from your Runtime Identity block (`vigil assess agent list` "
                "shows the registered dispatches)"
            ),
        )
    return agent_id


def _link_write_dispatch(connection, engagement_id: int, provenance: dict[str, Any] | None) -> str | None:
    """A link write's attributed dispatch: its ``provenance.agent_id``, validated."""
    return _require_editing_dispatch(
        connection, engagement_id, (provenance or {}).get("agent_id"), field="provenance.agent_id"
    )


def _validate_variant_link_target(
    connection, engagement_id: int, *, finding_id: int, link_kind: str,
    target_kind: str, target_id: int | None, target_ref: str,
    excluded_link_id: int | None = None,
) -> None:
    if link_kind == "variant-of":
        raise HTTPException(status_code=400, detail=(
            "Ambiguous variant relationship: use variant_of for an explicit child finding, "
            "or related for independent findings sharing a class or pattern."
        ))
    if link_kind != "variant_of":
        return
    if target_kind != "finding":
        raise HTTPException(status_code=400, detail="variant_of requires target_kind='finding'; use related for other entities")
    target = connection.execute(
        "SELECT id FROM assessment_findings WHERE engagement_id=? AND "
        + ("slug=?" if target_ref else "id=?"),
        (engagement_id, target_ref if target_ref else target_id),
    ).fetchone()
    if target is None:
        raise HTTPException(status_code=404, detail="variant_of parent finding not found in this engagement")
    if int(target["id"]) == finding_id:
        raise HTTPException(status_code=400, detail="variant_of cannot point to the same finding")
    # UNION deduplicates visited nodes, including cycles already present in
    # historical data. Traverse explicit active finding ancestry only; a
    # retargeted link's old edge is not part of the proposed graph.
    cycle = connection.execute(
        """
        WITH RECURSIVE ancestors(id) AS (
            SELECT ?
            UNION
            SELECT parent.id FROM ancestors
            JOIN assessment_finding_links AS links
              ON links.finding_id=ancestors.id AND links.engagement_id=?
             AND links.link_kind='variant_of' AND links.target_kind='finding'
             AND links.retired_at IS NULL AND links.id<>COALESCE(?, -1)
            JOIN assessment_findings AS parent
              ON parent.engagement_id=links.engagement_id AND parent.id=(
                  CASE WHEN links.target_ref<>'' THEN (
                      SELECT id FROM assessment_findings
                      WHERE engagement_id=links.engagement_id AND slug=links.target_ref
                  ) ELSE links.target_id END
              )
        )
        SELECT 1 FROM ancestors WHERE id=? LIMIT 1
        """,
        (int(target["id"]), engagement_id, excluded_link_id, finding_id),
    ).fetchone()
    if cycle is not None:
        raise HTTPException(status_code=400, detail="variant_of would create a finding ancestry cycle; use related for independent findings")


# Link target kinds that name a row of the engagement's attack-surface ledger by
# id, with the read that lists the ids. Coverage readiness reads ``surface`` links
# as the structured finding<->surface relation, so a link that names no row would
# block or clear on nothing.
_ENTITY_LINK_TARGETS: Final[dict[str, tuple[str, str]]] = {
    "surface": ("assessment_surfaces", "`vigil assess fetch surfaces --paginate`"),
    "request_variant": (
        "assessment_request_variants", "`vigil assess fetch request-variants --paginate`"
    ),
    "service": ("assessment_services", "the service_id on its coverage or probe rows"),
}


def _validate_entity_link_target(
    connection, engagement_id: int, *, target_kind: str, target_id: int | None, target_ref: str,
) -> None:
    entry = _ENTITY_LINK_TARGETS.get(str(target_kind))
    if entry is None:
        return
    table, listing = entry
    if target_id is None or target_ref:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{target_kind} links require target_id (the {target_kind} id) and no target_ref",
        )
    row = connection.execute(
        f"SELECT 1 FROM {table} WHERE engagement_id = ? AND id = ?",
        (engagement_id, int(target_id)),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{target_kind} {target_id} does not exist in this engagement; read the ids from {listing}",
        )


def _finding_link_read_projection(row) -> dict[str, Any]:
    result = dict(row)
    if result["link_kind"] == "variant-of" and result["retired_at"] is None:
        result["relationship_warning"] = (
            "Historical ambiguous variant relationship; retained as recorded and does not "
            "establish child/root semantics. Review its evidence, retire it, and explicitly "
            "record variant_of for a child or related for an independent finding."
        )
    return result


def _validate_proof_run_link_target(
    connection,
    engagement_id: int,
    *,
    link_kind: str,
    target_kind: str,
    target_id: int | None,
    target_ref: str,
) -> None:
    if link_kind != "proof_run":
        return
    if target_kind != "assessment_run" or target_id is None or target_ref:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="proof_run links require target_kind='assessment_run' and target_id",
        )
    run = connection.execute(
        "SELECT id FROM assessment_runs WHERE engagement_id = ? AND id = ?",
        (engagement_id, int(target_id)),
    ).fetchone()
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="proof_run target does not belong to this engagement",
        )


def _validate_corroboration_link_target(
    connection,
    engagement_id: int,
    *,
    link_kind: str,
    target_kind: str,
    target_id: int | None,
    target_ref: str,
) -> None:
    """A corroboration names exactly one dispatch this engagement recorded.

    The check runs on every path that writes the link (the generic route, a
    finding record's ``links`` array, the merge link copy, a retarget), so no
    corroboration can name a lane the dispatch ledger never saw.
    """
    if link_kind != CORROBORATION_LINK_KIND:
        return
    if target_kind != "dispatch" or target_id is not None or not target_ref:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"{CORROBORATION_LINK_KIND} links require target_kind='dispatch' and "
                "target_ref=<agent_id> of a recorded dispatch; use `vigil assess "
                "finding corroborate <slug> --dispatch <agent_id>`"
            ),
        )
    dispatch = connection.execute(
        "SELECT 1 FROM assessment_dispatches WHERE engagement_id = ? AND agent_id = ?",
        (engagement_id, target_ref),
    ).fetchone()
    if dispatch is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"{CORROBORATION_LINK_KIND} target {target_ref} is not a recorded "
                "dispatch in this engagement; pass the agent_id `vigil assess agent "
                "start` recorded for the corroborating lane"
            ),
        )


def _require_independent_corroboration(
    connection,
    engagement_id: int,
    *,
    finding: dict[str, Any] | Any,
    agent_id: str,
) -> None:
    """Refuse a corroboration from the lane that authored or edited the finding.

    Re-deriving a finding means reaching it without having written it. The
    author is the finding's ``provenance.agent_id``; an editor is a dispatch a
    transition attributes through its actor or ``metadata.dispatch_agent_id``.
    """
    slug = str(finding["slug"])
    if _row_workflow_status(finding) == "merged":
        target = connection.execute(
            "SELECT slug FROM assessment_findings WHERE engagement_id = ? AND id = ?",
            (engagement_id, finding["merged_into_finding_id"]),
        ).fetchone()
        survivor = str(target["slug"]) if target is not None else "the merge target"
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{slug} was merged into {survivor}; corroborate {survivor} instead",
        )
    author = str(_json_object(finding["provenance_json"]).get("agent_id") or "").strip()
    if author and author == agent_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"dispatch {agent_id} authored {slug}; a corroboration records a "
                "different lane that re-derived the finding independently"
            ),
        )
    edited = connection.execute(
        """
        SELECT 1 FROM assessment_finding_transitions
        WHERE engagement_id = ? AND finding_id = ?
          AND (actor = ? OR json_extract(metadata_json, '$.dispatch_agent_id') = ?)
        LIMIT 1
        """,
        (engagement_id, int(finding["id"]), agent_id, agent_id),
    ).fetchone()
    if edited is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"dispatch {agent_id} edited {slug}; a corroboration records a lane "
                "that re-derived the finding without writing to it"
            ),
        )


def _corroboration_state(
    connection, engagement_id: int, *, finding_id: int
) -> dict[str, Any]:
    """The live lanes that independently re-derived one finding.

    One entry per distinct dispatch with an active ``corroborated_by`` link, in
    the order the lanes were linked. The finding's own author never counts,
    even when a merge copied a corroboration that names it onto the survivor.
    """
    finding = connection.execute(
        "SELECT provenance_json FROM assessment_findings WHERE engagement_id = ? AND id = ?",
        (engagement_id, finding_id),
    ).fetchone()
    author = (
        str(_json_object(finding["provenance_json"]).get("agent_id") or "").strip()
        if finding is not None
        else ""
    )
    rows = connection.execute(
        """
        SELECT links.id, links.target_ref, links.notes, links.created_at,
               dispatches.agent_role
        FROM assessment_finding_links AS links
        LEFT JOIN assessment_dispatches AS dispatches
          ON dispatches.engagement_id = links.engagement_id
         AND dispatches.agent_id = links.target_ref
        WHERE links.engagement_id = ? AND links.finding_id = ?
          AND links.link_kind = ? AND links.target_kind = 'dispatch'
          AND links.retired_at IS NULL
        ORDER BY links.id
        """,
        (engagement_id, finding_id, CORROBORATION_LINK_KIND),
    ).fetchall()
    lanes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        agent_id = str(row["target_ref"] or "")
        if not agent_id or agent_id == author or agent_id in seen:
            continue
        seen.add(agent_id)
        lanes.append({
            "agent_id": agent_id,
            "agent_role": str(row["agent_role"] or ""),
            "link_id": int(row["id"]),
            "reason": str(row["notes"] or ""),
            "linked_at": row["created_at"],
        })
    count = len(lanes)
    return {
        "lane_count": count,
        "dispatches": lanes,
        "summary": (
            f"independently re-derived by {count} lane{'' if count == 1 else 's'}"
            if count
            else ""
        ),
    }


def _record_relationship_change(
    connection,
    *,
    engagement_id: int,
    finding: dict[str, Any] | Any,
    actor: str,
    relationship_change: dict[str, Any] | None,
    dispatch_agent_id: str | None = None,
) -> dict[str, Any]:
    """Apply the finding change policy to a relationship write; return its verdict fields."""
    # ``findings`` owns the transition ledger and imports this module for merge
    # helpers, so the reverse dependency must resolve only after module loading.
    from .findings import _apply_relationship_change

    return _apply_relationship_change(
        connection,
        engagement_id=engagement_id,
        finding=finding,
        actor=dispatch_agent_id or actor,
        relationship_change=relationship_change,
        dispatch_agent_id=dispatch_agent_id,
    )



def _root_cause_link_metadata(link: dict[str, Any]) -> dict[str, Any]:
    provenance = _json_object(link.get("provenance_json", "{}"))
    effect = str(provenance.get("root_cause_effect") or DEFAULT_ROOT_CAUSE_EFFECT).strip()
    if effect not in ROOT_CAUSE_EFFECTS:
        effect = DEFAULT_ROOT_CAUSE_EFFECT
    order_value = provenance.get("sibling_order")
    try:
        sibling_order = int(order_value) if order_value not in (None, "") else None
    except (TypeError, ValueError):
        sibling_order = None
    return {
        "root_cause_slug": str(link.get("target_ref", "") or ""),
        "root_cause_note": str(link.get("notes", "") or ""),
        "root_cause_effect": effect,
        "sibling_order": sibling_order,
        "root_cause_link_id": link.get("id"),
    }

def _is_root_cause_link(link: dict[str, Any] | Any) -> bool:
    return str(link["link_kind"]) == ROOT_CAUSE_LINK_KIND and str(link["target_kind"]) == "finding"


def _active_finding_link(
    connection,
    engagement_id: int,
    *,
    finding_id: int,
    link_kind: str,
    target_kind: str,
    target_id: int | None,
    target_ref: str,
):
    return connection.execute(
        """
        SELECT *
        FROM assessment_finding_links
        WHERE engagement_id = ? AND finding_id = ? AND link_kind = ?
          AND target_kind = ? AND target_id IS ? AND target_ref = ?
          AND retired_at IS NULL
        """,
        (engagement_id, finding_id, link_kind, target_kind, target_id, target_ref),
    ).fetchone()


def _upsert_finding_link(
    connection,
    engagement_id: int,
    *,
    finding_id: int,
    link_kind: str,
    target_kind: str,
    target_id: int | None,
    target_ref: str,
    notes: str,
    provenance: dict[str, Any] | None,
) -> dict[str, Any]:
    _validate_variant_link_target(
        connection, engagement_id, finding_id=finding_id,
        link_kind=link_kind, target_kind=target_kind,
        target_id=target_id, target_ref=target_ref,
    )
    _validate_proof_run_link_target(
        connection, engagement_id,
        link_kind=link_kind, target_kind=target_kind,
        target_id=target_id, target_ref=target_ref,
    )
    _validate_corroboration_link_target(
        connection, engagement_id,
        link_kind=link_kind, target_kind=target_kind,
        target_id=target_id, target_ref=target_ref,
    )
    _validate_entity_link_target(
        connection, engagement_id,
        target_kind=target_kind, target_id=target_id, target_ref=target_ref,
    )
    if str(target_kind) == "finding" and target_ref:
        target_ref = _resolve_existing_finding_slug(
            connection,
            engagement_id,
            target_ref,
            field="target_ref",
        )
    if str(target_kind) == "finding":
        # The guard belongs to the upsert, not only to the two public link verbs:
        # the merge link-copy path reaches this function directly, and a copied
        # edge whose target IS the merge target produced a live `related -> self`
        # row that `finding get` then returned as an outbound link.
        self_referential = (
            target_ref
            and connection.execute(
                "SELECT 1 FROM assessment_findings "
                "WHERE engagement_id = ? AND id = ? AND slug = ?",
                (engagement_id, finding_id, target_ref),
            ).fetchone() is not None
        ) or (target_id is not None and int(target_id) == int(finding_id))
        if self_referential:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="finding cannot link to itself",
            )
    row = _active_finding_link(
        connection,
        engagement_id,
        finding_id=finding_id,
        link_kind=link_kind,
        target_kind=target_kind,
        target_id=target_id,
        target_ref=target_ref,
    )
    if row is None:
        cursor = connection.execute(
            """
            INSERT INTO assessment_finding_links (
                engagement_id, finding_id, link_kind, target_kind, target_id, target_ref, notes, provenance_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (engagement_id, finding_id, link_kind, target_kind, target_id, target_ref, notes, _json_text(provenance)),
        )
        row = connection.execute("SELECT * FROM assessment_finding_links WHERE id = ?", (cursor.lastrowid,)).fetchone()
    else:
        connection.execute(
            """
            UPDATE assessment_finding_links
            SET notes = ?, provenance_json = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (_common._append_notes(row["notes"], notes), _merge_object_text(row["provenance_json"], provenance), row["id"]),
        )
        row = connection.execute("SELECT * FROM assessment_finding_links WHERE id = ?", (row["id"],)).fetchone()
    assert row is not None
    return dict(row)

def create_finding_link(
    engagement_id: int,
    *,
    finding_slug: str,
    link_kind: str,
    target_kind: str,
    target_id: int | None,
    target_ref: str,
    notes: str,
    provenance: dict[str, Any] | None,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        finding_slug = _resolve_existing_finding_slug(connection, engagement.id, finding_slug)
        if str(target_kind) == "finding" and target_ref:
            target_ref = _resolve_existing_finding_slug(
                connection,
                engagement.id,
                target_ref,
                field="target_ref",
            )
        finding = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, finding_slug),
        ).fetchone()
        editor = _link_write_dispatch(connection, engagement.id, provenance)
        if str(target_kind) == "finding":
            if target_ref == finding_slug or (
                target_id is not None and int(target_id) == int(finding["id"])
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="finding cannot link to itself",
                )
        elif link_kind == DUPLICATE_LINK_KIND:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"{DUPLICATE_LINK_KIND} links must target another finding "
                    "(target_kind='finding')"
                ),
            )
        if link_kind == DUPLICATE_LINK_KIND and not target_ref:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"{DUPLICATE_LINK_KIND} links require the duplicated finding's slug",
            )
        if link_kind == CORROBORATION_LINK_KIND:
            _validate_corroboration_link_target(
                connection, engagement.id,
                link_kind=link_kind, target_kind=target_kind,
                target_id=target_id, target_ref=target_ref,
            )
            _require_independent_corroboration(
                connection, engagement.id, finding=finding, agent_id=target_ref,
            )
        # A SUPPRESSED target is deliberately allowed here, and only here: pointing
        # at the false positive this rediscovery duplicates is the whole point.
        # ``list_finding_groups`` reads root-cause links only, so a duplicate link
        # cannot fold a killed finding back into a report group.
        before_link = _active_finding_link(
            connection,
            engagement.id,
            finding_id=int(finding["id"]),
            link_kind=link_kind,
            target_kind=target_kind,
            target_id=target_id,
            target_ref=target_ref,
        )
        accounted_before = _finding_accounts_for_files(connection, engagement.id, finding)
        link = _upsert_finding_link(
            connection,
            engagement.id,
            finding_id=int(finding["id"]),
            link_kind=link_kind,
            target_kind=target_kind,
            target_id=target_id,
            target_ref=target_ref,
            notes=notes,
            provenance=provenance,
        )
        verdict = _record_relationship_change(
            connection,
            engagement_id=engagement.id,
            finding=finding,
            actor=str((provenance or {}).get("source_name") or "operator"),
            relationship_change=_relationship_change(
                operation="created",
                before=before_link,
                after=link,
            ),
            dispatch_agent_id=editor,
        )
    return {
        **link,
        **verdict,
        "advisories": _variant_link_advisories(
            engagement.id, finding_slug, link, accounted_before=accounted_before,
        ),
    }


def _finding_accounts_for_files(connection, engagement_id: int, finding) -> bool:
    # Imported here: code_analysis imports the state_manager package.
    from ..code_analysis import finding_accounts_for_files

    return finding_accounts_for_files(connection, engagement_id, int(finding["id"]))


def _variant_link_advisories(
    engagement_id: int, finding_slug: str, link: dict[str, Any] | Any,
    *, accounted_before: bool,
) -> list[dict[str, Any]]:
    """Files a live ``variant_of`` link stopped *finding_slug* accounting for.

    A `finding` receipt accounts for its file only while its finding is a root,
    so the link un-accounts every file the child's receipts alone held. Read
    after the link committed; ``[]`` for any other link, and when the finding's
    anchors had already lapsed before the write (a retarget of a live
    ``variant_of`` link, or a link on a killed finding, un-accounts nothing new).
    """
    if not accounted_before or str(link["link_kind"]) != "variant_of" or link["retired_at"]:
        return []
    # Imported here: code_analysis imports the state_manager package.
    from ..code_analysis import finding_anchor_lapse_advisories

    return finding_anchor_lapse_advisories(engagement_id, finding_slug)

def set_root_cause_link(
    engagement_id: int,
    *,
    finding_slug: str,
    root_cause_slug: str,
    sibling_order: int | None,
    root_cause_effect: str,
    note: str,
    source_name: str,
    provenance: dict[str, Any] | None,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    effect = (root_cause_effect or DEFAULT_ROOT_CAUSE_EFFECT).strip()
    if effect not in ROOT_CAUSE_EFFECTS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"invalid root_cause_effect: {root_cause_effect}")
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        finding_slug = _resolve_existing_finding_slug(connection, engagement.id, finding_slug)
        root_cause_slug = _resolve_existing_finding_slug(
            connection,
            engagement.id,
            root_cause_slug,
            field="root_cause_slug",
        )
        finding = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, finding_slug),
        ).fetchone()
        root = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, root_cause_slug),
        ).fetchone()
        editor = _link_write_dispatch(connection, engagement.id, provenance)
        if int(finding["id"]) == int(root["id"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="finding cannot be its own root cause")
        if _is_suppressed_workflow_status(_row_workflow_status(finding)):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "merged or false-positive findings cannot be linked as siblings; "
                    f"record the relation with `vigil assess finding link {finding_slug} "
                    f"--link-kind {DUPLICATE_LINK_KIND} --target-kind finding "
                    f"--target-ref {root_cause_slug}`"
                ),
            )
        if _is_suppressed_workflow_status(_row_workflow_status(root)):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "merged or false-positive findings cannot be root causes; "
                    f"record the duplication with `vigil assess finding link {finding_slug} "
                    f"--link-kind {DUPLICATE_LINK_KIND} --target-kind finding "
                    f"--target-ref {root_cause_slug}`"
                ),
            )
        root_parent = connection.execute(
            """
            SELECT 1
            FROM assessment_finding_links
            WHERE engagement_id = ?
              AND finding_id = ?
              AND link_kind = ?
              AND target_kind = 'finding'
              AND retired_at IS NULL
            LIMIT 1
            """,
            (engagement.id, int(root["id"]), ROOT_CAUSE_LINK_KIND),
        ).fetchone()
        if root_parent is not None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="nested root-cause groups are not supported")
        finding_is_root = connection.execute(
            """
            SELECT 1
            FROM assessment_finding_links
            WHERE engagement_id = ?
              AND target_ref = ?
              AND link_kind = ?
              AND target_kind = 'finding'
              AND finding_id != ?
              AND retired_at IS NULL
            LIMIT 1
            """,
            (engagement.id, finding_slug, ROOT_CAUSE_LINK_KIND, int(finding["id"])),
        ).fetchone()
        if finding_is_root is not None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="nested root-cause groups are not supported")

        existing_link = connection.execute(
            """
            SELECT *
            FROM assessment_finding_links
            WHERE engagement_id = ?
              AND finding_id = ?
              AND link_kind = ?
              AND target_kind = 'finding'
              AND retired_at IS NULL
            LIMIT 1
            """,
            (engagement.id, int(finding["id"]), ROOT_CAUSE_LINK_KIND),
        ).fetchone()

        if (
            sibling_order is None
            and existing_link is not None
            and str(existing_link["target_ref"]) == root_cause_slug
        ):
            existing_metadata = _json_object(existing_link["provenance_json"])
            existing_order = existing_metadata.get("sibling_order")
            try:
                sibling_order = int(existing_order)
            except (TypeError, ValueError):
                sibling_order = None
        if sibling_order is None:
            row = connection.execute(
                """
                SELECT MAX(
                    CAST(json_extract(provenance_json, '$.sibling_order') AS INTEGER)
                ) AS highest
                FROM assessment_finding_links
                WHERE engagement_id = ?
                  AND link_kind = ?
                  AND target_kind = 'finding'
                  AND target_ref = ?
                  AND finding_id != ?
                  AND retired_at IS NULL
                """,
                (engagement.id, ROOT_CAUSE_LINK_KIND, root_cause_slug, int(finding["id"])),
            ).fetchone()
            sibling_order = int(row["highest"] or 0) + 1 if row is not None else 1
        if sibling_order < 1:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="sibling_order must be >= 1")

        metadata = (
            _json_object(existing_link["provenance_json"])
            if existing_link is not None
            else {}
        )
        metadata.update(provenance or {})
        metadata["sibling_order"] = sibling_order
        metadata["root_cause_effect"] = effect
        if source_name:
            metadata.setdefault("source_name", source_name)

        if existing_link is None:
            link = _upsert_finding_link(
                connection,
                engagement.id,
                finding_id=int(finding["id"]),
                link_kind=ROOT_CAUSE_LINK_KIND,
                target_kind="finding",
                target_id=int(root["id"]),
                target_ref=root_cause_slug,
                notes=note,
                provenance=metadata,
            )
        else:
            connection.execute(
                """
                UPDATE assessment_finding_links
                SET target_id = ?,
                    target_ref = ?,
                    notes = ?,
                    provenance_json = ?,
                    retired_at = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    int(root["id"]),
                    root_cause_slug,
                    _common._append_notes(existing_link["notes"], note),
                    _json_text(metadata),
                    int(existing_link["id"]),
                ),
            )
            updated_link = connection.execute(
                "SELECT * FROM assessment_finding_links WHERE id = ?",
                (int(existing_link["id"]),),
            ).fetchone()
            assert updated_link is not None
            link = dict(updated_link)
        verdict = _record_relationship_change(
            connection,
            engagement_id=engagement.id,
            finding=finding,
            actor=source_name,
            relationship_change=_relationship_change(
                operation="created" if existing_link is None else "updated",
                before=existing_link,
                after=link,
            ),
            dispatch_agent_id=editor,
        )
    result = dict(link)
    result["finding_slug"] = finding_slug
    result.update(_root_cause_link_metadata(result))
    result.update(verdict)
    return result

def clear_root_cause_link(
    engagement_id: int, *, finding_slug: str, dispatch_agent_id: str | None = None
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        finding_slug = _resolve_existing_finding_slug(connection, engagement.id, finding_slug)
        editor = _require_editing_dispatch(connection, engagement.id, dispatch_agent_id)
        finding = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, finding_slug),
        ).fetchone()
        before_links = connection.execute(
            """
            SELECT * FROM assessment_finding_links
            WHERE engagement_id = ? AND finding_id = ? AND link_kind = ?
              AND target_kind = 'finding' AND retired_at IS NULL
            ORDER BY id
            """,
            (engagement.id, int(finding["id"]), ROOT_CAUSE_LINK_KIND),
        ).fetchall()
        cursor = connection.execute(
            """
            UPDATE assessment_finding_links
            SET retired_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE engagement_id = ?
              AND finding_id = ?
              AND link_kind = ?
              AND target_kind = 'finding'
              AND retired_at IS NULL
            """,
            (engagement.id, int(finding["id"]), ROOT_CAUSE_LINK_KIND),
        )
        after_links = [
            connection.execute(
                "SELECT * FROM assessment_finding_links WHERE id = ?",
                (int(link["id"]),),
            ).fetchone()
            for link in before_links
        ]
        verdict = _record_relationship_change(
            connection,
            engagement_id=engagement.id,
            finding=finding,
            actor="operator",
            relationship_change=_relationship_collection_change(
                operation="cleared",
                before=list(before_links),
                after=[link for link in after_links if link is not None],
            ),
            dispatch_agent_id=editor,
        )
    return {"finding_slug": finding_slug, "cleared": int(cursor.rowcount), **verdict}

def list_finding_links(
    engagement_id: int,
    *,
    finding_slug: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Typed finding relationships, newest first, retired history included.

    ``finding_slug`` keeps the links recorded on that one finding (its exact
    slug, as each row's ``finding_slug`` reads). The filter and the
    ``limit``/``offset`` window run in the query over the stable
    ``updated_at DESC, id DESC`` order, so a page is the same slice of the
    listing whichever way it is read.
    """
    engagement = _engagement_or_404(engagement_id)
    where = "links.engagement_id = ?"
    params: list[Any] = [engagement.id]
    if finding_slug is not None:
        where += " AND findings.slug = ?"
        params.append(finding_slug)
    window = ""
    if limit is not None:
        window = " LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
    elif offset:
        window = " LIMIT -1 OFFSET ?"
        params.append(int(offset))
    with _common.get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT links.*, findings.slug AS finding_slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS findings ON findings.id = links.finding_id
            WHERE {where}
            ORDER BY links.updated_at DESC, links.id DESC{window}
            """,
            tuple(params),
        ).fetchall()
    return [_finding_link_read_projection(row) for row in rows]


# Findings per ``IN (...)`` read, well under SQLite's bound-parameter ceiling.
_LINK_READ_CHUNK = 500


def finding_links_by_finding(
    connection, engagement_id: int, finding_ids: list[int]
) -> dict[int, list[dict[str, Any]]]:
    """Each finding's recorded links, retired history included, oldest first.

    The ``links`` half of :func:`finding_link_state` for many findings at once, in
    the ``/finding-links`` row shape: one query per chunk of findings, so a list
    page costs a bounded number of reads however many rows it holds.
    """
    ids = sorted({int(finding_id) for finding_id in finding_ids})
    grouped: dict[int, list[dict[str, Any]]] = {finding_id: [] for finding_id in ids}
    for start in range(0, len(ids), _LINK_READ_CHUNK):
        chunk = ids[start:start + _LINK_READ_CHUNK]
        rows = connection.execute(
            f"""
            SELECT links.*, findings.slug AS finding_slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS findings ON findings.id = links.finding_id
            WHERE links.engagement_id = ?
              AND links.finding_id IN ({", ".join("?" for _ in chunk)})
            ORDER BY links.id
            """,
            (engagement_id, *chunk),
        ).fetchall()
        for row in rows:
            grouped[int(row["finding_id"])].append(_finding_link_read_projection(row))
    return grouped


def finding_link_state(
    connection, engagement_id: int, *, finding_id: int, finding_slug: str
) -> dict[str, Any]:
    """One finding's recorded relationships in the ``/finding-links`` row shape.

    ``links`` are recorded ON the finding, retired history included; ``inbound_links``
    are recorded on other findings and target it, which is the only place a parent
    sees its ``variant_of`` children or a root its ``root_cause`` siblings. Both keep
    retired rows, so a reader checks ``retired_at``. A non-empty ``target_ref``
    names the target, as in variant ancestry; ``target_id`` only when it is empty.
    ``corroboration`` summarises the live ``corroborated_by`` links: the
    distinct lanes, other than the author, that independently re-derived it.
    """
    inbound = connection.execute(
        """
        SELECT links.*, findings.slug AS finding_slug
        FROM assessment_finding_links AS links
        JOIN assessment_findings AS findings ON findings.id = links.finding_id
        WHERE links.engagement_id = ? AND links.finding_id <> ?
          AND links.target_kind = 'finding'
          AND CASE WHEN links.target_ref <> '' THEN links.target_ref = ?
              ELSE links.target_id = ? END
        ORDER BY links.id
        """,
        (engagement_id, finding_id, finding_slug, finding_id),
    ).fetchall()
    return {
        "links": finding_links_by_finding(connection, engagement_id, [finding_id])[
            int(finding_id)
        ],
        "inbound_links": [_finding_link_read_projection(row) for row in inbound],
        "corroboration": _corroboration_state(
            connection, engagement_id, finding_id=finding_id
        ),
    }


def update_finding_link(
    engagement_id: int,
    *,
    finding_slug: str,
    link_id: int,
    target_kind: str | None,
    target_id: int | None,
    target_ref: str | None,
    notes: str | None,
    provenance: dict[str, Any] | None,
    retired: bool | None,
) -> dict[str, Any]:
    """Correct or retire a generic link in place, preserving its durable id."""
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        finding_slug = _resolve_existing_finding_slug(
            connection, engagement.id, finding_slug
        )
        finding = connection.execute(
            "SELECT * FROM assessment_findings "
            "WHERE engagement_id = ? AND slug = ?",
            (engagement.id, finding_slug),
        ).fetchone()
        link = connection.execute(
            "SELECT * FROM assessment_finding_links "
            "WHERE engagement_id = ? AND finding_id = ? AND id = ?",
            (engagement.id, int(finding["id"]), int(link_id)),
        ).fetchone()
        if link is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="finding link not found",
            )
        editor = _link_write_dispatch(connection, engagement.id, provenance)
        if _is_root_cause_link(link):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="use the root-cause lifecycle for root-cause links",
            )
        if target_kind is not None and target_id is None and target_ref is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="changing target_kind requires target_id or target_ref",
            )

        next_kind = str(target_kind) if target_kind is not None else str(link["target_kind"])
        if target_ref is not None:
            next_id = None
            next_ref = str(target_ref)
        elif target_id is not None:
            next_id = target_id
            next_ref = ""
        else:
            next_id = link["target_id"]
            next_ref = str(link["target_ref"])
        if next_kind == "finding":
            if next_ref:
                next_ref = _resolve_existing_finding_slug(
                    connection,
                    engagement.id,
                    next_ref,
                    field="target_ref",
                )
                target = connection.execute(
                    "SELECT id FROM assessment_findings "
                    "WHERE engagement_id = ? AND slug = ?",
                    (engagement.id, next_ref),
                ).fetchone()
            else:
                target = connection.execute(
                    "SELECT id, slug FROM assessment_findings "
                    "WHERE engagement_id = ? AND id = ?",
                    (engagement.id, next_id),
                ).fetchone()
                if target is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="target_id finding not found",
                    )
                next_ref = str(target["slug"])
            assert target is not None
            next_id = int(target["id"])
        if next_kind == "finding" and (
            next_ref == finding_slug
            or (next_id is not None and int(next_id) == int(finding["id"]))
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="finding cannot link to itself",
            )
        if next_id is None and not next_ref:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="finding link requires target_id or target_ref",
            )
        _validate_proof_run_link_target(
            connection, engagement.id,
            link_kind=str(link["link_kind"]), target_kind=next_kind,
            target_id=next_id, target_ref=next_ref,
        )
        if not retired and (target_id is not None or target_ref is not None or target_kind is not None):
            _validate_entity_link_target(
                connection, engagement.id,
                target_kind=next_kind, target_id=next_id, target_ref=next_ref,
            )
        if not retired and str(link["link_kind"]) == CORROBORATION_LINK_KIND:
            _validate_corroboration_link_target(
                connection, engagement.id,
                link_kind=CORROBORATION_LINK_KIND, target_kind=next_kind,
                target_id=next_id, target_ref=next_ref,
            )
            if retired is False or next_ref != str(link["target_ref"]):
                _require_independent_corroboration(
                    connection, engagement.id, finding=finding, agent_id=next_ref,
                )

        if not retired and str(link["link_kind"]) == "variant_of":
            _validate_variant_link_target(
                connection, engagement.id, finding_id=int(finding["id"]),
                link_kind="variant_of", target_kind=next_kind,
                target_id=next_id, target_ref=next_ref, excluded_link_id=int(link_id),
            )

        accounted_before = _finding_accounts_for_files(connection, engagement.id, finding)
        next_notes = str(link["notes"]) if notes is None else str(notes)
        next_provenance = _merge_object_text(
            link["provenance_json"], provenance
        )
        if retired is None:
            retired_sql = "retired_at"
        elif retired:
            retired_sql = "CURRENT_TIMESTAMP"
        else:
            retired_sql = "NULL"
        connection.execute(
            f"""
            UPDATE assessment_finding_links
            SET target_kind = ?, target_id = ?, target_ref = ?,
                notes = ?, provenance_json = ?,
                retired_at = {retired_sql},
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                next_kind,
                next_id,
                next_ref,
                next_notes,
                next_provenance,
                int(link_id),
            ),
        )
        updated = connection.execute(
            "SELECT * FROM assessment_finding_links WHERE id = ?",
            (int(link_id),),
        ).fetchone()
        assert updated is not None
        verdict = _record_relationship_change(
            connection,
            engagement_id=engagement.id,
            finding=finding,
            actor=str((provenance or {}).get("source_name") or "operator"),
            relationship_change=_relationship_change(
                operation="updated",
                before=link,
                after=updated,
            ),
            dispatch_agent_id=editor,
        )
    result = dict(updated)
    result["finding_slug"] = finding_slug
    result.update(verdict)
    result["advisories"] = _variant_link_advisories(
        engagement.id, finding_slug, updated, accounted_before=accounted_before,
    )
    return result

def finding_linked_surface_ids(
    connection, engagement_id: int, *, workflow_statuses: Iterable[str]
) -> set[int]:
    """Surface ids a finding in ``workflow_statuses`` is linked to by a recorded relation.

    This is the one rule for "this surface belongs to a finding" (coverage
    readiness reads it; a shared host is not a relation). A finding reaches a
    surface through an active ``surface`` link, through an active
    ``request_variant`` link to a variant the surface is linked to in
    ``surface_request_variant_links``, or through a probe run recorded for the
    finding against such a variant. The variant joins are read here rather than
    copied into links at write time, so a surface linked to the variant later
    still counts. A stored ``surface`` link whose all-digit ``target_ref`` names
    the surface id counts too: surface links now require ``target_id``, but rows
    written before that check keep their relation.
    """
    statuses = sorted({str(value) for value in workflow_statuses})
    if not statuses:
        return set()
    placeholders = ",".join("?" * len(statuses))
    rows = connection.execute(
        f"""
        WITH linked_findings AS (
            SELECT id FROM assessment_findings
            WHERE engagement_id = ? AND status IN ({placeholders})
        ),
        finding_variants AS (
            SELECT links.target_id AS request_variant_id
            FROM assessment_finding_links AS links
            JOIN linked_findings ON linked_findings.id = links.finding_id
            WHERE links.engagement_id = ? AND links.target_kind = 'request_variant'
              AND links.target_id IS NOT NULL AND links.retired_at IS NULL
            UNION
            SELECT probes.request_variant_id
            FROM assessment_probe_runs AS probes
            JOIN linked_findings ON linked_findings.id = probes.finding_id
            WHERE probes.engagement_id = ? AND probes.request_variant_id IS NOT NULL
        )
        SELECT COALESCE(links.target_id, CAST(links.target_ref AS INTEGER)) AS surface_id
        FROM assessment_finding_links AS links
        JOIN linked_findings ON linked_findings.id = links.finding_id
        WHERE links.engagement_id = ? AND links.target_kind = 'surface'
          AND links.retired_at IS NULL
          AND (
              links.target_id IS NOT NULL
              OR (links.target_ref <> '' AND links.target_ref NOT GLOB '*[^0-9]*')
          )
        UNION
        SELECT variant_links.surface_id
        FROM surface_request_variant_links AS variant_links
        JOIN finding_variants
          ON finding_variants.request_variant_id = variant_links.request_variant_id
        WHERE variant_links.engagement_id = ?
        """,
        (engagement_id, *statuses, engagement_id, engagement_id, engagement_id, engagement_id),
    ).fetchall()
    return {int(row["surface_id"]) for row in rows}


def list_finding_groups(engagement_id: int, *, root_slug: str | None = None) -> list[dict[str, Any]]:
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        finding_rows = connection.execute(
            """
            SELECT findings.*, merged.slug AS merged_into_slug
            FROM assessment_findings AS findings
            LEFT JOIN assessment_findings AS merged ON merged.id = findings.merged_into_finding_id
            WHERE findings.engagement_id = ?
            """,
            (engagement.id,),
        ).fetchall()
        findings_by_slug = {
            str(row["slug"]): _serialize_finding_record(row)
            for row in finding_rows
        }
        if root_slug is not None and root_slug not in findings_by_slug:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="root finding not found")
        params: tuple[Any, ...]
        root_filter = ""
        if root_slug is not None:
            root_filter = "AND links.target_ref = ?"
            params = (engagement.id, ROOT_CAUSE_LINK_KIND, root_slug)
        else:
            params = (engagement.id, ROOT_CAUSE_LINK_KIND)
        link_rows = connection.execute(
            f"""
            SELECT links.*, findings.slug AS finding_slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS findings ON findings.id = links.finding_id
            WHERE links.engagement_id = ?
              AND links.link_kind = ?
              AND links.target_kind = 'finding'
              AND links.retired_at IS NULL
              {root_filter}
            ORDER BY links.updated_at DESC, links.id DESC
            """,
            params,
        ).fetchall()

    groups: dict[str, dict[str, Any]] = {}
    if root_slug is not None:
        groups[root_slug] = {
            "root": findings_by_slug[root_slug],
            "siblings": [],
            "sibling_count": 0,
            "residual_path_count": 0,
            "highest_severity": findings_by_slug[root_slug].get("severity", "info"),
        }
    for row in link_rows:
        link = dict(row)
        sibling_slug = str(link.get("finding_slug", "") or "")
        root_ref = str(link.get("target_ref", "") or "")
        sibling = findings_by_slug.get(sibling_slug)
        root = findings_by_slug.get(root_ref)
        if sibling is None or root is None:
            continue
        sibling_record = dict(sibling)
        sibling_record.update(_root_cause_link_metadata(link))
        group = groups.setdefault(
            root_ref,
            {
                "root": root,
                "siblings": [],
                "sibling_count": 0,
                "residual_path_count": 0,
                "highest_severity": root.get("severity", "info"),
            },
        )
        group["siblings"].append(sibling_record)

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
    return sorted(
        groups.values(),
        key=lambda group: (
            -SEVERITY_RANK.get(str(group.get("highest_severity", "info")), 0),
            str(group["root"].get("slug", "")),
        ),
    )
