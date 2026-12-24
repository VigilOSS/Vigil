"""Canonical engagement-phase rosters — the ONE source of truth.

Vigil runs three independent engagement tracks, each with its own ordered phase
roster that terminates in the shared ``complete`` state:

- **web** (red / runtime): ``recon → collect → consume-test → verify → exploit
  → report``.
- **code** (white-box source analysis): ``ingest → classify-map → hunt →
  verify-variant → fuzz``. This is a deliberately DISTINCT vocabulary, not an
  alternate spelling of the web one.
- **blue** (incident response): ``intake → triage → investigate → verify →
  respond → report``.

New engagements persist each enabled phase in ``scope.json.tracks``. Legacy
engagements keep ``current_phase`` and optional ``code_phase`` until repaired.

Consumers must import from here rather than re-declaring a literal:

- ``kali_audit.ALLOWED_PHASES`` — the fail-closed ``--phase`` audit enum.
- ``contracts.CATALOG_PHASES`` — the per-phase command catalog.
- ``commands/transition_phase.py`` — the guarded scope.json transition orders.
- ``commands/check_phase_readiness.py`` — the per-phase readiness composition.

The backend readiness assembly
(``orchestrator/backend/app/services/state_manager/phase_readiness.py``) cannot
import this module at runtime — the backend does not depend on the agent tree —
so it declares a matching tuple, and the frontend waterfalls declare matching
TypeScript literals. ``orchestrator/backend/tests/test_phase_roster.py`` pins
every one of those copies against this module; add a phase here and that test
tells you which surfaces still need it.

Phase values are **persisted**: ``scope.json`` carries the current phase and
``assessment_command_runs.phase`` stores the audit tag as plain TEXT. Renaming a
value therefore orphans existing engagements and historical rows; extend the
roster instead, and route any short or legacy spelling through
``PHASE_INPUT_ALIASES`` so the second spelling stays at the input boundary and
never reaches stored state or branching logic.
"""
from __future__ import annotations

from pathlib import Path


#: The one state every track terminates in. Not a working phase: no readiness
#: gate, no audit tag, no per-phase operator doc.
TERMINAL_PHASE = "complete"

#: Ordered web (red / runtime) working phases — the canonical spellings that
#: land in ``scope.json.current_phase`` and in ``assessment_command_runs.phase``.
WEB_PHASES: tuple[str, ...] = (
    "recon",
    "collect",
    "consume-test",
    "verify",
    "exploit",
    "report",
)

#: Ordered white-box code-analysis working phases (``scope.json.code_phase``).
CODE_PHASES: tuple[str, ...] = (
    "ingest",
    "classify-map",
    "hunt",
    "verify-variant",
    "fuzz",
)

#: The code phase that classifies every admitted file and records the module
#: map and threat model the later code roles read (dispatched to code-architect).
CODE_CLASSIFY_PHASE: str = CODE_PHASES[1]


def code_phase_doc(phase: str) -> str:
    """The repository-relative operator doc of a code phase.

    Docs are ``agent/phases/code-phase-<index>-<slug>.md``, one per phase in
    roster order, the slug naming the phase with an optional qualifier (phase 0
    is ``ingest-index``); ``orchestrator/backend/tests/test_phase_roster.py``
    pins them. Raises ``ValueError`` for a phase outside ``CODE_PHASES``.
    """
    index = CODE_PHASES.index(phase)
    docs = sorted((Path(__file__).resolve().parents[3] / "phases").glob(f"code-phase-{index}-{phase}*.md"))
    return f"agent/phases/{docs[0].name if docs else f'code-phase-{index}-{phase}.md'}"


def web_phase_doc(phase: str) -> str:
    """The repository-relative operator doc of a web phase.

    Docs are ``agent/phases/phase-<number>-<phase>.md``, one per working phase;
    the numbers follow the operator's phase index, where folded sub-phases (3
    Perimeter, 7 Athena) live inside their parent's doc, so they skip.
    ``orchestrator/backend/tests/test_phase_roster.py`` pins one doc per phase.
    Raises ``ValueError`` for a phase outside ``WEB_PHASES``.
    """
    if phase not in WEB_PHASES:
        raise ValueError(f"{phase!r} is not a web phase")
    docs = sorted((Path(__file__).resolve().parents[3] / "phases").glob(f"phase-[0-9]*-{phase}.md"))
    if len(docs) != 1:
        raise ValueError(f"expected one operator doc for web phase {phase!r}, found {len(docs)}")
    return f"agent/phases/{docs[0].name}"


#: Ordered blue incident-response working phases (``scope.json.current_phase``).
BLUE_PHASES: tuple[str, ...] = (
    "intake",
    "triage",
    "investigate",
    "verify",
    "respond",
    "report",
)

#: The full transition orders `vigil assess transition-phase` walks, terminal
#: state included.
WEB_TRANSITION_PHASES: tuple[str, ...] = (*WEB_PHASES, TERMINAL_PHASE)
CODE_TRANSITION_PHASES: tuple[str, ...] = (*CODE_PHASES, TERMINAL_PHASE)
BLUE_TRANSITION_PHASES: tuple[str, ...] = (*BLUE_PHASES, TERMINAL_PHASE)

#: Audit tags for code-track work — one per ``CODE_PHASES`` entry, in the same
#: order, derived by the rule ``code-<first word of the phase>``. The code track
#: carries its own phase names, so its command-run rows take a ``code-``-prefixed
#: vocabulary that cannot collide with a web phase, abbreviated where the phase
#: name is compound (``code-classify`` ← ``classify-map``, ``code-verify`` ←
#: ``verify-variant``). A new code phase therefore gets its tag for free; if two
#: phases ever share a first word the derived tags would collide, which
#: ``test_phase_roster.py`` fails on.
CODE_PHASE_AUDIT_TAGS: tuple[str, ...] = tuple(
    f"code-{phase.split('-')[0]}" for phase in CODE_PHASES
)

#: Half-phase tags for mid-engagement work between formal phase transitions.
#: The dispatching agent passes these explicitly when the snapshot in scope.json
#: does not match what the dispatch was actually authorized for.
HALF_PHASE_AUDIT_TAGS: tuple[str, ...] = ("recon-pivot", "exploit-recon")

#: The complete ``--phase`` vocabulary an audited command run may be tagged
#: with. Derived, never re-spelled, so the audit enum cannot drift from the web
#: roster it extends.
AUDIT_PHASE_TAGS: tuple[str, ...] = (
    *WEB_PHASES,
    *CODE_PHASE_AUDIT_TAGS,
    *HALF_PHASE_AUDIT_TAGS,
)

#: Spellings accepted on INPUT and resolved to a canonical roster value. These
#: exist because the readiness surfaces historically used the short ``consume``
#: form; they are a boundary convenience only — nothing stores or branches on
#: them. Never add an alias whose target is not already in a roster.
PHASE_INPUT_ALIASES: dict[str, str] = {
    "consume": "consume-test",
    "consume_test": "consume-test",
}


def canonical_phase(phase: str) -> str:
    """Normalize a caller-supplied phase token to its canonical spelling.

    Lower-cases, trims, and resolves ``PHASE_INPUT_ALIASES``. An unrecognized
    value is returned normalized but unchanged — validation belongs to the
    caller, which knows which roster applies.
    """
    key = (phase or "").strip().lower()
    return PHASE_INPUT_ALIASES.get(key, key)


def resolve_track_phase(phase: str) -> str:
    """Resolve a phase token to the track-roster phase it names.

    ``canonical_phase`` first, then a code audit tag maps to the code track
    phase it tags (``code-hunt`` → ``hunt``, ``code-verify`` →
    ``verify-variant``), by the index alignment ``CODE_PHASE_AUDIT_TAGS``
    guarantees. Two tokens that resolve to the same value name the same phase,
    which is how a grant and a lane's own account of the phase it ran are
    compared. Anything else is returned as ``canonical_phase`` leaves it, so
    an unknown token stays visible to the caller that validates it. This is a
    comparison and dispatch-grant normalisation, not an input alias: command-run
    rows store the audit tag, which ``code_audit_tag`` maps back to.
    """
    key = canonical_phase(phase)
    if key in CODE_PHASE_AUDIT_TAGS:
        return CODE_PHASES[CODE_PHASE_AUDIT_TAGS.index(key)]
    return key


def code_audit_tag(phase: str) -> str:
    """Map a code track phase to its audit tag — the inverse of ``resolve_track_phase``.

    ``canonical_phase`` first, then a ``CODE_PHASES`` entry maps to its
    index-aligned ``CODE_PHASE_AUDIT_TAGS`` entry (``hunt`` → ``code-hunt``,
    ``verify-variant`` → ``code-verify``). Anything else is returned as
    ``canonical_phase`` leaves it. It is the one track-phase → audit-tag
    mapping: catalogue lookups use it so the track spelling ``agent start``
    stores in a code lane's packet finds the commands tagged for that phase,
    and ``kali --phase`` (``kali_audit.audit_phase_tag``) uses it to accept that
    spelling and record the audit tag.
    """
    key = canonical_phase(phase)
    if key in CODE_PHASES:
        return CODE_PHASE_AUDIT_TAGS[CODE_PHASES.index(key)]
    return key


__all__ = [
    "AUDIT_PHASE_TAGS",
    "BLUE_PHASES",
    "BLUE_TRANSITION_PHASES",
    "CODE_PHASES",
    "CODE_PHASE_AUDIT_TAGS",
    "CODE_TRANSITION_PHASES",
    "HALF_PHASE_AUDIT_TAGS",
    "PHASE_INPUT_ALIASES",
    "TERMINAL_PHASE",
    "WEB_PHASES",
    "WEB_TRANSITION_PHASES",
    "canonical_phase",
    "code_audit_tag",
    "code_phase_doc",
    "resolve_track_phase",
    "web_phase_doc",
]
