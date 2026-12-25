"""Drift tests for the canonical vulnerability-class taxonomy.

`agent/scripts/assess/lib/vuln_taxonomy.py` is the ONE source of truth for the
cross-track vuln vocabulary. Everything else — skill `vuln_class:` frontmatter,
the gf-bucket signal table, `surface_type`, the `--technique` enum, and the code
track's family lists — must reference only canonical classes, and every canonical
class must reach a real skill (modulo a tiny, justified allowlist). These tests
fail CI the moment any side drifts (a typo'd class, an unmapped bucket, a new
skill that forgot its `vuln_class:`), which is exactly what keeps the original
24-skill blind spot from silently reopening.

Host-side modules (`assess.lib.*`) are imported by inserting the agent scripts
root on `sys.path`, mirroring `test_check_scope_coverage.py`. The code track
lives in the backend (`app.services.code_analysis`), imported normally.
"""
from __future__ import annotations

import ast
import inspect
import textwrap
from pathlib import Path

import pytest


_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPTS_ROOT = _REPO_ROOT / "agent" / "scripts"

from assess.lib import (  # noqa: E402
    audit_enums,
    classify_buckets,
    surfaces,
    treesitter_catalogues,
    treesitter_index,
    treesitter_lightweight,
    treesitter_streaming,
    vuln_taxonomy,
)
from app.services import code_analysis  # noqa: E402


KNOWN_SKILLLESS_CLASSES: frozenset[str] = frozenset(
    {
        "ldap-injection",
        "path-authz",
        # Added (vuln-taxonomy-audit 2026-07): real, WSTG-documented classes
        # with no reliable gf-style URL/param signal (so no bucket) and no
        # existing skill whose scope honestly covers them yet — allowlisted
        # rather than forcing an unbacked skill mapping, mirroring
        # `ldap-injection`/`path-authz` above. `ssi-injection` DOES have a
        # bucket (`ssi`, extension-based) but still has no dedicated skill.
        "xpath-injection",
        "ssi-injection",
        "clickjacking",
        "csv-injection",
        # Added (infrastructure family, 2026-09): the three build/deploy classes
        # the structural indexer emits. Vigil has no build-hardening or
        # deployment-review skill, and the skills that look adjacent are not
        # honest owners: `code-vulnerability-analysis`/`code-variant-analysis`
        # are Trail-of-Bits taint-tracing over application source, not Dockerfile
        # or CI config review; `cicd-security` is a GitHub-Actions checklist
        # whose own allowlist entry below records that no single class dominates
        # it; `sdk-supply-chain-security` is mobile-SDK scoped, so declaring
        # `supply-chain` there would route a `RUN curl | sh` to a mobile
        # specialist; `container-escape-detection` is an inside-the-container
        # escape procedure, not a review of a `USER`-less Dockerfile. Per
        # AGENTS.md ("do not invent a class to clear the test" — the same rule
        # read the other way), these are allowlisted until a real
        # build/deployment-hardening skill is written, rather than bolted onto a
        # skill whose scope does not cover them.
        "privilege-escalation",
        "network-exposure",
        "supply-chain",
    }
)


def test_every_skill_vuln_class_is_canonical():
    """Forward consistency: a typo'd or un-canonical class in any skill's
    `vuln_class:` frontmatter FAILS CI."""
    canonical = vuln_taxonomy.all_classes()
    skill_classes = vuln_taxonomy.load_skill_vuln_classes()
    assert skill_classes, "no skill declares vuln_class — frontmatter loader is broken"
    offenders: list[str] = []
    for skill, classes in sorted(skill_classes.items()):
        for cls in classes:
            if cls not in canonical:
                offenders.append(f"{skill} -> {cls}")
    assert not offenders, (
        "Skills declare non-canonical vuln_class values (add them to "
        "VULN_CLASSES or fix the frontmatter):\n  " + "\n  ".join(offenders)
    )


def test_code_families_subset_of_canonical():
    """Code alignment-by-inclusion: every class the code track validates against
    (`SLOT_VULN_CLASSES` + `MARKUP_SIGNAL_FAMILIES` + `CONTEXT_TAG_VULN_CLASSES`)
    is canonical."""
    canonical = vuln_taxonomy.all_classes()
    code_classes: set[str] = set()
    for groups in code_analysis.SLOT_VULN_CLASSES.values():
        for families in groups.values():
            code_classes.update(families)
    for families in code_analysis.MARKUP_SIGNAL_FAMILIES.values():
        code_classes.update(families)
    for groups in code_analysis.CONTEXT_TAG_VULN_CLASSES.values():
        for families in groups.values():
            code_classes.update(families)
    assert code_classes, "code track family lists are empty — wrong module?"
    non_canonical = sorted(code_classes - canonical)
    assert not non_canonical, (
        "code_analysis declares classes not in VULN_CLASSES (the code track "
        "must align by inclusion):\n  " + "\n  ".join(non_canonical)
    )


# Classes the structural indexer attaches to a sink that are deliberately NOT
# reachable as a required code-track family.
#
# `_applicable_families_for_file` computes what `done` demands and what the
# effort gate holds, from slot types, language and the architect's context tags.
# A class the indexer emits but that map can never produce is a signal that
# points at nothing: the hunter reads it off the index and no closeout ever
# asks about it. Each entry below is therefore a DECISION with a stated reason,
# never silence — mirroring `TECHNIQUE_EXEMPT_CLASSES`. If the code track CAN
# honestly demand the class, it belongs in a `SLOT_VULN_CLASSES` or
# `CONTEXT_TAG_VULN_CLASSES` row instead.
CODE_FAMILY_EXEMPT_INDEXER_CLASSES: dict[str, str] = {
    # Refinements of a coarse code-track rollup the map already requires: the
    # indexer names the specific sink, closeout asks about the family.
    "sqli": "refines the `injection` / `web-app-injection` families the slot map already requires",
    "ssti": "refines the `injection` / `web-app-injection` families the slot map already requires",
    "xss": "refines the `web-app-injection` family the managed slot rows already require",
    "mass-assignment": "refines the `web-app-injection` family the managed slot rows already require",
    "lfi": "refines the `path-traversal` family every file-reading slot row already requires",
    "rfi": "refines the `path-traversal` family every file-reading slot row already requires",
    "clickjacking": "a response-header and framing posture of a rendered page, not a property of the source file the hunter reviews",
    # The infrastructure family, for the same reason its skill allowlist entry
    # above records: Vigil has no build-hardening or deployment-review skill,
    # so there is no reviewer to hold to the family.
    "privilege-escalation": "build/deploy hardening read out of a Dockerfile or shell script; Vigil has no build-hardening skill to own the review",
    "network-exposure": "a declared port in a Dockerfile or compose file; Vigil has no deployment-review skill to own the review",
    "supply-chain": "build-time provenance read out of a Dockerfile or CI config; Vigil has no build-hardening skill to own the review",
}


def _string_list(node: ast.AST) -> list[str] | None:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    values: list[str] = []
    for element in node.elts:
        if not isinstance(element, ast.Constant) or not isinstance(element.value, str):
            return None
        values.append(element.value)
    return values


def indexer_emitted_vuln_classes() -> set[str]:
    """Every vuln class the structural indexer can attach to a sink.

    The sink catalogue and the two pattern tables are read at runtime. The
    Dockerfile, shell, markup and template readers build their sinks inline, so
    their classes live in function bodies rather than a table and are swept out
    of the module source instead — a literal `"vuln_classes": [...]` entry, or
    the third argument of a local `flag(kind, line, classes)` helper.
    """
    emitted: set[str] = set()
    for definition in treesitter_catalogues._SINK_DEFINITIONS:
        emitted.update(definition["vuln_classes"])
    for _kind, _pattern, classes in treesitter_lightweight._PS_SINK_PATTERNS:
        emitted.update(classes)
    for patterns in treesitter_streaming._STREAM_EXTRA_SINK_PATTERNS.values():
        for _kind, _pattern, classes in patterns:
            emitted.update(classes)
    emitted.update(treesitter_catalogues._PHP_FILE_INCLUSION_VULN_CLASSES)
    emitted.update(treesitter_lightweight._FREEMARKER_URL_VULN_CLASSES)
    for module in (
        treesitter_catalogues,
        treesitter_index,
        treesitter_lightweight,
        treesitter_streaming,
    ):
        emitted.update(_literal_vuln_classes(
            ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        ))
    return emitted


def _literal_vuln_classes(tree: ast.AST) -> set[str]:
    """Classes written inline: a `"vuln_classes": [...]` entry, or the third
    argument of a local `flag(kind, line, classes)` helper."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "vuln_classes"
                    and (values := _string_list(value)) is not None
                ):
                    found.update(values)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "flag"
            and len(node.args) == 3
            and (values := _string_list(node.args[2])) is not None
        ):
            found.update(values)
    return found


def _function_vuln_classes(function) -> set[str]:
    return _literal_vuln_classes(ast.parse(textwrap.dedent(inspect.getsource(function))))


def _table_vuln_classes(rows, *, skip_kinds: frozenset[str] = frozenset()) -> set[str]:
    return {cls for row in rows if row["kind"] not in skip_kinds for cls in row["vuln_classes"]}


# Blade and Twig replace the HTML pass's `{{ }}` row with their own reading of
# the construct; FreeMarker keeps it.
_HTML_PASS_SKIPPED_KINDS = {
    "html": frozenset(),
    "blade": frozenset({"template_interpolation"}),
    "twig": frozenset({"template_interpolation"}),
    "freemarker": frozenset(),
}


def markup_index_vuln_classes(language: str) -> set[str]:
    """Every class one markup language's index can tag a sink with: its
    lightweight extractor (and the HTML pass it builds on) plus its streaming
    fallback rows."""
    lightweight = treesitter_lightweight
    classes = {
        cls
        for _kind, _pattern, row_classes in treesitter_streaming._STREAM_EXTRA_SINK_PATTERNS.get(
            language, []
        )
        for cls in row_classes
    }
    if language == "css":
        classes |= _table_vuln_classes(lightweight._CSS_SINK_PATTERNS)
        classes |= _function_vuln_classes(lightweight._extract_css)
        return classes
    classes |= _table_vuln_classes(
        lightweight._HTML_LINE_SINK_PATTERNS, skip_kinds=_HTML_PASS_SKIPPED_KINDS[language]
    )
    classes |= _function_vuln_classes(lightweight._extract_html)
    if language != "html":
        classes |= _function_vuln_classes(getattr(lightweight, f"_extract_{language}"))
    if language == "freemarker":
        classes |= set(lightweight._FREEMARKER_URL_VULN_CLASSES)
    return classes


def test_markup_sink_class_table_matches_what_each_index_tags():
    """`MARKUP_SINK_VULN_CLASSES` is what each markup language's families are
    derived from, so it must say exactly what that language's index can tag."""
    assert set(code_analysis.MARKUP_SINK_VULN_CLASSES) == set(_HTML_PASS_SKIPPED_KINDS) | {"css"}
    drift = {
        language: (sorted(declared), sorted(markup_index_vuln_classes(language)))
        for language, declared in code_analysis.MARKUP_SINK_VULN_CLASSES.items()
        if set(declared) != markup_index_vuln_classes(language)
    }
    assert not drift, (
        "MARKUP_SINK_VULN_CLASSES (declared, indexed) disagrees with the markup "
        f"extractors: {drift}"
    )


@pytest.mark.parametrize("language", sorted(code_analysis.MARKUP_SINK_VULN_CLASSES))
def test_every_markup_sink_class_maps_to_a_family_or_is_exempt(language):
    undecided = sorted(
        cls
        for cls in code_analysis.MARKUP_SINK_VULN_CLASSES[language]
        if cls not in code_analysis.MARKUP_SINK_CLASS_FAMILIES
        and cls not in CODE_FAMILY_EXEMPT_INDEXER_CLASSES
    )
    assert not undecided, (language, undecided)
    derived = {
        family
        for cls in code_analysis.MARKUP_SINK_VULN_CLASSES[language]
        for family in code_analysis.MARKUP_SINK_CLASS_FAMILIES.get(cls, ())
    }
    assert derived <= code_analysis.MARKUP_SIGNAL_FAMILIES[language]


def code_track_required_families() -> set[str]:
    """Every class `_applicable_families_for_file` can ever require."""
    families: set[str] = set()
    for groups in code_analysis.SLOT_VULN_CLASSES.values():
        for group_families in groups.values():
            families.update(group_families)
    for group_families in code_analysis.MARKUP_SIGNAL_FAMILIES.values():
        families.update(group_families)
    for groups in code_analysis.CONTEXT_TAG_VULN_CLASSES.values():
        for group_families in groups.values():
            families.update(group_families)
    return families


def test_every_indexer_emitted_class_is_required_or_exempt_with_a_reason():
    """REVERSE drift guard, mirroring the bidirectional technique guard.

    `test_code_families_subset_of_canonical` proves the families the code track
    REQUIRES are canonical. Without this direction the indexer can keep emitting
    a class that no slot or context-tag row can ever turn into a required
    family: the hunter reads it off the structural index, closeout never asks
    about it, and the class silently means nothing on the code track.
    """
    emitted = indexer_emitted_vuln_classes()
    assert len(emitted) > 15, (
        "the indexer-class sweep found almost nothing — the sink tables moved "
        "or the inline literals changed shape, so this guard is no longer "
        "measuring anything"
    )
    required = code_track_required_families()
    unreachable = sorted(emitted - required - set(CODE_FAMILY_EXEMPT_INDEXER_CLASSES))
    assert not unreachable, (
        "the structural indexer emits classes that no code-track row can turn "
        "into a required family, so closeout can never ask about them. Add a "
        "row to SLOT_VULN_CLASSES / CONTEXT_TAG_VULN_CLASSES in "
        "app/services/code_analysis.py, or add "
        "the class to CODE_FAMILY_EXEMPT_INDEXER_CLASSES in this file with a "
        "one-line reason:\n  " + "\n  ".join(unreachable)
    )


def test_code_family_exemptions_stay_an_honest_ledger():
    """The exemption list must not rot: an entry that is no longer emitted, or
    that a later row DID make required, has to leave."""
    canonical = vuln_taxonomy.all_classes()
    emitted = indexer_emitted_vuln_classes()
    required = code_track_required_families()
    stale: list[str] = []
    for cls, reason in sorted(CODE_FAMILY_EXEMPT_INDEXER_CLASSES.items()):
        if not reason.strip():
            stale.append(f"{cls} (exempt with no stated reason)")
        if cls not in canonical:
            stale.append(f"{cls} (not a canonical class)")
        elif cls not in emitted:
            stale.append(f"{cls} (the indexer no longer emits it — drop the entry)")
        elif cls in required:
            stale.append(f"{cls} (now a required code-track family — drop the entry)")
    assert not stale, (
        "Stale CODE_FAMILY_EXEMPT_INDEXER_CLASSES entries:\n  " + "\n  ".join(stale)
    )


def test_every_technique_enum_value_is_mapped_and_canonical():
    """Every TECHNIQUE_ENUM value is a key in TECHNIQUE_TO_CLASS; every mapped
    (non-None) class is canonical."""
    canonical = vuln_taxonomy.all_classes()
    mapping = vuln_taxonomy.TECHNIQUE_TO_CLASS
    unmapped = [t for t in audit_enums.TECHNIQUE_ENUM if t not in mapping]
    assert not unmapped, (
        "TECHNIQUE_ENUM values missing from TECHNIQUE_TO_CLASS:\n  "
        + "\n  ".join(unmapped)
    )
    bad_class = sorted(
        cls for cls in mapping.values() if cls is not None and cls not in canonical
    )
    assert not bad_class, (
        "TECHNIQUE_TO_CLASS maps to non-canonical classes:\n  " + "\n  ".join(bad_class)
    )


def test_every_web_testable_class_has_a_technique_tag():
    """REVERSE drift guard: a canonical class that is not explicitly exempt must
    be RUNNABLE as `kali exec --technique <X>`.

    The forward guard above only proves the tags that exist are canonical. Without
    this direction a class can be added to VULN_CLASSES, get a skill, become a
    legal `record-probe --attack-family` (which only WARNs out-of-vocab) and still
    hard-fail `kali exec --technique` with CI green — the "record it" and "run it"
    surfaces silently disagreeing. Reachability is measured through TECHNIQUE_ENUM,
    not through TECHNIQUE_TO_CLASS keys, because the enum is what the host-side CLI
    validates against: a mapping row with no enum value is still not runnable.
    """
    canonical = vuln_taxonomy.all_classes()
    exempt = vuln_taxonomy.TECHNIQUE_EXEMPT_CLASSES
    mapping = vuln_taxonomy.TECHNIQUE_TO_CLASS

    stale = sorted(exempt - canonical)
    assert not stale, (
        "TECHNIQUE_EXEMPT_CLASSES names classes that are not in VULN_CLASSES — a "
        "rename or removal left a stale exemption. Fix TECHNIQUE_EXEMPT_CLASSES in "
        "agent/scripts/assess/lib/vuln_taxonomy.py:\n  " + "\n  ".join(stale)
    )

    both = sorted(exempt & {cls for cls in mapping.values() if cls is not None})
    assert not both, (
        "classes are BOTH exempt and mapped by a --technique tag; the two sets are "
        "disjoint by construction. Drop the entry from TECHNIQUE_EXEMPT_CLASSES in "
        "agent/scripts/assess/lib/vuln_taxonomy.py:\n  " + "\n  ".join(both)
    )

    runnable = {
        mapping[technique]
        for technique in audit_enums.TECHNIQUE_ENUM
        if mapping.get(technique) is not None
    }
    untagged = sorted(canonical - runnable - exempt)
    assert not untagged, (
        "canonical vuln classes have no `kali exec --technique` tag, so a "
        "specialist can record them as --attack-family but cannot RUN them:\n  "
        + "\n  ".join(untagged)
        + "\nAdd the tag to TECHNIQUE_ENUM in "
        "agent/scripts/assess/lib/audit_enums.py AND the matching row to "
        "TECHNIQUE_TO_CLASS in agent/scripts/assess/lib/vuln_taxonomy.py. If no "
        "network probe can carry the tag (code-track or coarse-rollup class), add "
        "it to TECHNIQUE_EXEMPT_CLASSES in vuln_taxonomy.py with a one-line reason."
    )


def test_every_surface_type_is_mapped_and_canonical():
    """Every surface_type is a key in SURFACE_TYPE_TO_CLASSES; every mapped class
    is canonical."""
    canonical = vuln_taxonomy.all_classes()
    mapping = vuln_taxonomy.SURFACE_TYPE_TO_CLASSES
    unmapped = sorted(st for st in surfaces.VALID_SURFACE_TYPES if st not in mapping)
    assert not unmapped, (
        "surface_types missing from SURFACE_TYPE_TO_CLASSES:\n  " + "\n  ".join(unmapped)
    )
    bad: list[str] = []
    for st, classes in mapping.items():
        for cls in classes:
            if cls not in canonical:
                bad.append(f"{st} -> {cls}")
    assert not bad, (
        "SURFACE_TYPE_TO_CLASSES maps to non-canonical classes:\n  " + "\n  ".join(bad)
    )


def test_every_gf_bucket_is_mapped_and_canonical():
    """Every gf-bucket in classify_buckets._BUCKETS is a key in
    GF_BUCKET_TO_CLASS; every non-None mapped class is canonical."""
    canonical = vuln_taxonomy.all_classes()
    mapping = vuln_taxonomy.GF_BUCKET_TO_CLASS
    bucket_names = [name for name, _w, _k, _p in classify_buckets._BUCKETS]
    unmapped = sorted(b for b in bucket_names if b not in mapping)
    assert not unmapped, (
        "gf-buckets missing from GF_BUCKET_TO_CLASS:\n  " + "\n  ".join(unmapped)
    )
    bad = sorted(
        cls for cls in mapping.values() if cls is not None and cls not in canonical
    )
    assert not bad, (
        "GF_BUCKET_TO_CLASS maps to non-canonical classes:\n  " + "\n  ".join(bad)
    )


def test_derive_bucket_skills_reproduces_legacy_eleven():
    """`derive_bucket_skills()` reproduces the legacy hand-maintained
    BUCKET_SKILLS for the 11 previously-mapped buckets EXACTLY (no regression).
    Tuples are sorted by `build_class_to_skills`."""
    expected = {
        "idor": ("idor-testing", "split-brain-idor"),
        "sqli": ("sqli-testing",),
        "ssrf": ("ssrf-testing",),
        "xss": ("xss-testing",),
        "ssti": ("ssti-testing",),
        "lfi": ("file-inclusion",),
        "img_traversal": ("file-inclusion",),
        "rce": ("command-injection",),
        "redirect": ("open-redirect-testing",),
        "cors": ("cors-testing",),
        "upload_fields": ("file-upload-testing",),
    }
    derived = vuln_taxonomy.derive_bucket_skills()
    for bucket, skills in expected.items():
        assert derived.get(bucket) == skills, (
            f"derive_bucket_skills()[{bucket!r}] = {derived.get(bucket)!r}, "
            f"expected {skills!r}"
        )


def test_eleven_web_exclusive_classes_stay_web_skill_only():
    """The 11 classes that reproduce the legacy gf-buckets must be declared
    ONLY by their canonical web skills — never by a code skill (so the code
    track aligns by inclusion without claiming a web-exclusive class)."""
    class_to_skills = vuln_taxonomy.build_class_to_skills()
    expected = {
        "idor": ("idor-testing", "split-brain-idor"),
        "sqli": ("sqli-testing",),
        "ssrf": ("ssrf-testing",),
        "xss": ("xss-testing",),
        "ssti": ("ssti-testing",),
        "lfi": ("file-inclusion",),
        "img-traversal": ("file-inclusion",),
        "cmdi": ("command-injection",),
        "open-redirect": ("open-redirect-testing",),
        "cors": ("cors-testing",),
        "file-upload": ("file-upload-testing",),
    }
    for cls, skills in expected.items():
        assert class_to_skills.get(cls) == skills, (
            f"web-exclusive class {cls!r} is declared by {class_to_skills.get(cls)!r}, "
            f"expected exactly {skills!r}"
        )


def test_every_canonical_class_maps_to_a_skill_or_is_allowlisted():
    """Completeness: every canonical class reaches ≥1 skill via
    `build_class_to_skills()`, except classes in the documented
    KNOWN_SKILLLESS_CLASSES allowlist. A new canonical class that wires to no
    skill (and isn't allowlisted) FAILS — closing the blind spot for good."""
    canonical = vuln_taxonomy.all_classes()
    covered = set(vuln_taxonomy.build_class_to_skills())
    uncovered = sorted((canonical - covered) - KNOWN_SKILLLESS_CLASSES)
    assert not uncovered, (
        "Canonical classes with no declaring skill and no allowlist entry "
        "(map one to a skill, or add it to KNOWN_SKILLLESS_CLASSES with a "
        "justification):\n  " + "\n  ".join(uncovered)
    )


def test_skilless_allowlist_has_no_stale_entries():
    """The allowlist must not rot: every entry must be (1) a real canonical
    class and (2) genuinely skill-less. If a class in the allowlist later gains
    a declaring skill, it must leave the allowlist so it stays an honest ledger."""
    canonical = vuln_taxonomy.all_classes()
    covered = set(vuln_taxonomy.build_class_to_skills())
    stale: list[str] = []
    for cls in sorted(KNOWN_SKILLLESS_CLASSES):
        if cls not in canonical:
            stale.append(f"{cls} (not a canonical class)")
        elif cls in covered:
            stale.append(f"{cls} (now has a skill — drop from allowlist)")
    assert not stale, "Stale KNOWN_SKILLLESS_CLASSES entries:\n  " + "\n  ".join(stale)


# The reverse completeness direction: skills with no `vuln_class:` at all are
# invisible to `check-phase-readiness --auto-redispatch`'s recommender (which
# derives from `load_skill_vuln_classes()`). Each entry here is a skill that
# legitimately has no single canonical class — a process/orchestration/reporting
# skill, a blue/IR investigation skill (detection process, not an offensive
# vuln-class hunt), a broad mobile checklist (mobile isn't a FAMILIES entry), or
# a multi-class checklist with no dominant single class. REMOVE an entry the
# moment the skill gains an accurate `vuln_class:`.
SKILLS_WITHOUT_VULN_CLASS: frozenset[str] = frozenset(
    {
        # Blue/IR investigation — detection/triage process, not an offensive hunt.
        "alert-fp-verification",
        "alert-triage",
        "athena-log-investigation",
        "aws-cloudtrail-investigation",
        "cobalt-strike-analysis",
        "dns-tunneling-detection",
        "edr-alert-triage",
        "google-workspaces",
        "incident-containment",
        "ioc-enrichment",
        "m365-signin-investigation",
        "network-threat-hunt",
        "okta-investigation",
        "phishing-triage",
        # Mobile — broad MASVS-style checklists spanning many classes; "mobile"
        # is not a FAMILIES entry in the taxonomy.
        "android-app-security",
        "ios-app-security",
        "masvs-privacy-testing",
        "mobile-fuzzing",
        "mobile-lab-setup",
        "sdk-supply-chain-security",
        # Process / orchestration / reporting / tool-mechanics / recon — no
        # single vuln class owns "how to dispatch", "how to verify", "how to
        # crawl", etc.
        "blind-triage",
        "browser-automation",
        "browser-semantic-analysis",
        "case-dispatching",
        "code-architecture-mapping",
        "code-finding-verification",
        "container-escape-detection",  # no container/kernel-escape class exists in the taxonomy
        "directory-fuzzing",
        "disclosure-deployment-shape-check",
        "exploit-playbook-authoring",
        "finding-verification",
        "gau-triage",
        "jira-issue-creation",  # reporting/tool-transport skill: file a Jira ticket, no vuln class
        "kali-exec",
        "nuclei-scanning",
        "osint-recon",
        "parameter-fuzzing",
        "phase-qc",
        "port-scanning",
        "report-generation",
        "subdomain-enumeration",
        "surface-collection",
        "tls-vhost-correlation",
        "vendor-platform-enum",
        "web-recon",
        "write-probe-script",
        # Multi-class checklist, no single canonical class dominates.
        "cicd-security",
        # Dependency derivation: establishes what a build ships and what the
        # reviewed code reaches. The class of any resulting finding is whatever
        # the component's own defect is (deserialization, cmdi, xxe, ...), so no
        # single canonical class owns the methodology.
        "dependency-analysis",
    }
)


def _all_skill_names() -> set[str]:
    skills_dir = vuln_taxonomy._default_skills_dir()
    return {d.name for d in skills_dir.iterdir() if (d / "SKILL.md").is_file()}


def test_every_skill_has_vuln_class_or_is_allowlisted():
    """Completeness (reverse direction): every skill declares ≥1 `vuln_class`
    via its frontmatter, except skills in the documented SKILLS_WITHOUT_VULN_CLASS
    allowlist. A new offensive/code skill that forgets `vuln_class:` (and isn't
    allowlisted) FAILS — this is what keeps the 48-skill blind spot from
    silently reopening."""
    all_skills = _all_skill_names()
    assert all_skills, "no skill directories found — path wrong?"
    declared = set(vuln_taxonomy.load_skill_vuln_classes())
    missing = sorted(all_skills - declared - SKILLS_WITHOUT_VULN_CLASS)
    assert not missing, (
        "Skills with no `vuln_class:` frontmatter and no allowlist entry (add "
        "`vuln_class:` naming a canonical class, or add the skill to "
        "SKILLS_WITHOUT_VULN_CLASS with a reason):\n  " + "\n  ".join(missing)
    )


def test_vuln_classless_allowlist_has_no_stale_entries():
    """The allowlist must not rot: every entry must be (1) a real skill
    directory and (2) genuinely still without a `vuln_class:`. If an allowlisted
    skill later gains one, it must leave the allowlist so it stays an honest
    ledger."""
    all_skills = _all_skill_names()
    declared = set(vuln_taxonomy.load_skill_vuln_classes())
    stale: list[str] = []
    for name in sorted(SKILLS_WITHOUT_VULN_CLASS):
        if name not in all_skills:
            stale.append(f"{name} (not a real skill directory)")
        elif name in declared:
            stale.append(f"{name} (now declares vuln_class — drop from allowlist)")
    assert not stale, "Stale SKILLS_WITHOUT_VULN_CLASS entries:\n  " + "\n  ".join(stale)


# ---------------------------------------------------------------------------
# The infrastructure family (2026-09): the indexer's build/deploy classes.
#
# `treesitter_index.py`'s lightweight Dockerfile / shell / HTML / CSS / streaming
# extractors emit `privilege-escalation`, `network-exposure` and `supply-chain`.
# None had a canonical home, because none of the 13 families was about
# infrastructure, build, or deployment — every candidate remap misroutes on the
# families' own definitions (`injection` needs untrusted input reaching an
# interpreter; `rfi` means request-time remote inclusion; `access-control`
# presumes a principal and a routed function; `debug-exposure` means an HTTP
# endpoint, not a declared port). `test_indexer_scan_scope.py` had to hold them
# in an `UNHOMED_VULN_CLASSES` exception so the "no invented class" invariant
# could stay enforced for everything else.
# ---------------------------------------------------------------------------

def test_infrastructure_family_homes_the_indexers_build_and_deploy_classes():
    """The three classes the structural indexer emits are canonical, and all
    three sit in the infrastructure family — not forced into `injection` or
    `disclosure`, which would reproduce the misroute one level up."""
    assert "infrastructure" in vuln_taxonomy.FAMILIES
    for cls in ("privilege-escalation", "network-exposure", "supply-chain"):
        assert vuln_taxonomy.is_valid_class(cls), cls
        assert vuln_taxonomy.family_of(cls) == "infrastructure", cls


# ---------------------------------------------------------------------------
# The reference mirror.
#
# `agent/references/runtime-guides/vuln-taxonomy.md` reproduces this module's
# FAMILIES / VULN_CLASSES / gf-bucket tables for specialists to read at runtime.
# The three tests below enforce that sync — the doc was hand-synced with
# nothing checking it until they landed. They check the DATA the mirror
# carries — family names, class membership, the declared class count, and the
# bucket/weight table — never its prose, headings or wording, which AGENTS.md's
# markdown-testing policy puts off limits. A reworded sentence stays free; a
# class that exists in code and not in the doc does not.
# ---------------------------------------------------------------------------

_TAXONOMY_DOC = (
    _REPO_ROOT / "agent" / "references" / "runtime-guides" / "vuln-taxonomy.md"
)


def _doc_section(heading: str) -> list[str]:
    """Lines between a `## <heading>` line and the next `## ` line."""
    lines = _TAXONOMY_DOC.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    inside = False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            inside = line[3:].strip().startswith(heading)
            continue
        if inside:
            out.append(line)
    return out


def _doc_family_classes() -> dict[str, set[str]]:
    """`{family: {class, ...}}` as the mirror's `## Families` section declares it."""
    import re

    families: dict[str, set[str]] = {}
    current: str | None = None
    for line in _doc_section("Families"):
        head = re.match(r"^### ([a-z0-9-]+) ", line)
        if head:
            current = head.group(1)
            families.setdefault(current, set())
            continue
        bullet = re.match(r"^- `([a-z0-9-]+)` ", line)
        if bullet and current:
            families[current].add(bullet.group(1))
    return families


def test_reference_mirror_declares_the_same_families_and_classes():
    doc = _doc_family_classes()
    assert set(doc) == set(vuln_taxonomy.FAMILIES), (
        "agent/references/runtime-guides/vuln-taxonomy.md lists different "
        "families than vuln_taxonomy.FAMILIES (the module is authoritative):\n"
        f"  only in doc:    {sorted(set(doc) - set(vuln_taxonomy.FAMILIES))}\n"
        f"  only in module: {sorted(set(vuln_taxonomy.FAMILIES) - set(doc))}"
    )
    expected: dict[str, set[str]] = {fam: set() for fam in vuln_taxonomy.FAMILIES}
    for cls, (fam, _desc) in vuln_taxonomy.VULN_CLASSES.items():
        expected[fam].add(cls)
    mismatched = {
        fam: (sorted(doc[fam] - expected[fam]), sorted(expected[fam] - doc[fam]))
        for fam in expected
        if doc[fam] != expected[fam]
    }
    assert not mismatched, (
        "the reference mirror's per-family class lists have drifted from "
        "VULN_CLASSES (family -> (only-in-doc, only-in-module)):\n  "
        + "\n  ".join(f"{fam}: {delta}" for fam, delta in sorted(mismatched.items()))
    )


def test_reference_mirror_frontmatter_states_the_real_class_count():
    import re

    text = _TAXONOMY_DOC.read_text(encoding="utf-8")
    match = re.search(r"Lists the (\d+) canonical classes", text)
    assert match, "the mirror's frontmatter no longer states a class count"
    assert int(match.group(1)) == len(vuln_taxonomy.VULN_CLASSES), (
        f"the mirror advertises {match.group(1)} canonical classes; "
        f"VULN_CLASSES holds {len(vuln_taxonomy.VULN_CLASSES)}"
    )


def test_reference_mirror_bucket_table_matches_the_bucket_definitions():
    import re

    rows: dict[str, int] = {}
    for line in _doc_section("gf-bucket"):
        row = re.match(r"^\| `([a-z0-9_-]+)` \| (\d+) \|", line)
        if row:
            rows[row.group(1)] = int(row.group(2))
    expected = {name: weight for name, weight, _k, _p in classify_buckets._BUCKETS}
    assert rows == expected, (
        "the reference mirror's gf-bucket table has drifted from "
        "classify_buckets._BUCKETS (name -> weight):\n"
        f"  only in doc:    {sorted(set(rows.items()) - set(expected.items()))}\n"
        f"  only in module: {sorted(set(expected.items()) - set(rows.items()))}"
    )


def test_code_coverage_and_trigger_vocabularies_are_the_canonical_one():
    """The two durable code-track writes speak the canonical vocabulary.

    `cwe_coverage[].family` is rendered as a real column by `code-coverage
    --cwe-matrix`, so a non-canonical family is phantom coverage in the
    operator's primary effort view. `cross_file_triggers[].vuln_class` becomes a
    durable obligation that no canonical required-family set can ever match. Both
    normalizers therefore validate membership here rather than only non-emptiness.
    """
    import pytest
    from fastapi import HTTPException

    canonical = vuln_taxonomy.all_classes()
    assert "sqli" in canonical and "typo-class" not in canonical

    accepted = code_analysis._normalize_cwe_coverage(
        [
            {"family": "sqli", "effort": 10},
            {"family": code_analysis.NOT_APPLICABLE_COVERAGE_FAMILY, "effort": 0},
        ]
    )
    assert [entry["family"] for entry in accepted] == [
        "sqli",
        code_analysis.NOT_APPLICABLE_COVERAGE_FAMILY,
    ]

    with pytest.raises(HTTPException) as coverage_error:
        code_analysis._normalize_cwe_coverage([{"family": "sqlii", "effort": 10}])
    assert coverage_error.value.status_code == 400
    assert "sqli" in coverage_error.value.detail

    accepted_triggers = code_analysis._normalize_cross_file_triggers(
        [{"file_path": "src/a.py", "vuln_class": "path-traversal", "reason": "shared"}]
    )
    assert [row["vuln_class"] for row in accepted_triggers] == ["path-traversal"]

    with pytest.raises(HTTPException) as trigger_error:
        code_analysis._normalize_cross_file_triggers(
            [{"file_path": "src/a.py", "vuln_class": "path-traversl", "reason": "shared"}]
        )
    assert trigger_error.value.status_code == 400
    assert "path-traversal" in trigger_error.value.detail
    # `not_applicable` marks an inspected-and-ruled-out coverage entry; a
    # trigger is an obligation and has no such marker.
    with pytest.raises(HTTPException):
        code_analysis._normalize_cross_file_triggers(
            [
                {
                    "file_path": "src/a.py",
                    "vuln_class": code_analysis.NOT_APPLICABLE_COVERAGE_FAMILY,
                    "reason": "shared",
                }
            ]
        )


def test_every_tagged_class_has_one_default_technique_that_maps_back_to_it():
    """The reverse of TECHNIQUE_TO_CLASS names one technique per class, and that
    technique credits exactly the class it was derived for."""
    mapping = vuln_taxonomy.TECHNIQUE_TO_CLASS
    reverse = vuln_taxonomy.CLASS_TO_TECHNIQUE
    tagged = {cls for cls in mapping.values() if cls is not None}
    assert set(reverse) == tagged
    for cls, technique in reverse.items():
        assert technique in audit_enums.TECHNIQUE_ENUM, technique
        assert mapping[technique] == cls, (cls, technique)


def test_each_skill_default_technique_credits_a_class_the_skill_declares():
    """A skill's default `--technique` is derived from its own `vuln_class:`
    frontmatter, so following it credits the skill's class, never a neighbour's."""
    skill_classes = vuln_taxonomy.load_skill_vuln_classes()
    defaults = vuln_taxonomy.skill_default_techniques()
    assert defaults, "no skill default technique was derived"
    for skill, techniques in defaults.items():
        declared = set(skill_classes[skill])
        assert techniques, skill
        for technique in techniques:
            assert vuln_taxonomy.TECHNIQUE_TO_CLASS[technique] in declared, (skill, technique)
    # Every skill whose classes have a technique tag gets a default.
    for skill, classes in skill_classes.items():
        if any(cls in vuln_taxonomy.CLASS_TO_TECHNIQUE for cls in classes):
            assert skill in defaults, skill


_SKILL_TECHNIQUE_TAG = __import__("re").compile(r"--technique[ =]`?([A-Z][A-Z0-9-]*)")


def test_every_technique_an_attack_skill_names_credits_its_own_or_a_declared_handoff_class():
    """Enum/frontmatter invariant: a `--technique X` an attack skill (one that
    declares `vuln_class:`) tells the agent to run either names a non-class tag
    (RECON, DISCOVERY, FUZZ, ...), credits one of the skill's own classes, or
    credits a class the taxonomy declares as that skill's hand-off. Anything else
    sends the auto-emitted probe's coverage to a class the skill does not test."""
    mapping = vuln_taxonomy.TECHNIQUE_TO_CLASS
    handoffs = vuln_taxonomy.SKILL_TECHNIQUE_HANDOFFS
    skill_classes = vuln_taxonomy.load_skill_vuln_classes()
    skills_dir = _REPO_ROOT / "agent" / "skills"
    offenders: list[str] = []
    for skill, classes in sorted(skill_classes.items()):
        allowed = set(classes) | set(handoffs.get(skill, {}))
        text = (skills_dir / skill / "SKILL.md").read_text(encoding="utf-8")
        for technique in sorted(set(_SKILL_TECHNIQUE_TAG.findall(text))):
            if technique not in mapping:
                offenders.append(f"{skill}: --technique {technique} is not a technique tag")
                continue
            credited = mapping[technique]
            if credited is not None and credited not in allowed:
                offenders.append(f"{skill}: --technique {technique} credits {credited}")
    assert not offenders, (
        "Attack skills name --technique tags whose class is neither declared in "
        "their vuln_class frontmatter nor listed in "
        "vuln_taxonomy.SKILL_TECHNIQUE_HANDOFFS for that skill:\n  "
        + "\n  ".join(offenders)
    )


def test_declared_skill_handoffs_name_real_skills_and_tagged_classes():
    skill_classes = vuln_taxonomy.load_skill_vuln_classes()
    for skill, classes in vuln_taxonomy.SKILL_TECHNIQUE_HANDOFFS.items():
        assert skill in skill_classes, skill
        for cls, reason in classes.items():
            assert cls in vuln_taxonomy.CLASS_TO_TECHNIQUE, (skill, cls)
            assert cls not in skill_classes[skill], (skill, cls)
            assert reason.strip(), (skill, cls)


def test_every_family_declares_exactly_one_dependency_scope():
    """`code-carry` withholds a cross-file family's review behind structural edges.

    The scope is a closed per-family attribute, so a new family cannot reach the
    carry predicate without saying whether its conclusions rest on other files.
    """
    assert set(vuln_taxonomy.FAMILY_DEPENDENCY_SCOPE) == set(vuln_taxonomy.FAMILIES)
    assert set(vuln_taxonomy.FAMILY_DEPENDENCY_SCOPE.values()) <= set(
        vuln_taxonomy.FAMILY_DEPENDENCY_SCOPES
    )
    for vuln_class in vuln_taxonomy.VULN_CLASSES:
        assert vuln_taxonomy.dependency_scope_of(vuln_class) in (
            vuln_taxonomy.FAMILY_DEPENDENCY_SCOPES
        ), vuln_class
    assert vuln_taxonomy.dependency_scope_of("not-a-class") is None
