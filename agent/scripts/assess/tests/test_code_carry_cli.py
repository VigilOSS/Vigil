"""`vigil assess code-carry`: the refresh summary, its paged reads and its artifacts.

The summary counts every set in full and names the read behind each one; the
preview and the apply both write ``summary.json`` and an ``owed-queue.json``
that `code-dispatch queue` reads as it is. ``--list`` pages one set, with
``--reason`` filtering refused by carry refusal reason and findings by stale
reason, and every query parameter it sends is one the route declares.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl

import pytest

from assess.commands import code_carry, code_dispatch
from assess.lib import contract_registry
from assess.tests._fake_client import StubClient

_REPO_ID = 3


def _block(rows: list[dict], *, total: int | None = None, name: str) -> dict:
    total = len(rows) if total is None else total
    return {
        "total": total,
        "rows": rows,
        "rows_omitted": total - len(rows),
        "full_list": (
            f"vigil assess code-carry --repo-id {_REPO_ID} --from-generation 4 --list {name}"
        ),
    }


def _owed_row(file_id: int, path: str, *, new: bool = False) -> dict:
    return {
        "file_id": file_id, "file_path": path, "repo_id": _REPO_ID,
        "classification": "unclassified" if new else "high", "new": new,
        "owed_reason": "no_accounted_attempt",
    }


def _pending_rebind_row(file_id: int, path: str, slug: str) -> dict:
    """A kept file whose carried `finding` attempt cites a finding still bound to the old generation."""
    return {
        "file_id": file_id, "file_path": path, "repo_id": _REPO_ID,
        "classification": "high", "new": False, "owed_reason": "finding_not_current",
        "next": f"vigil assess finding rebind {slug} (or vigil assess finding verify {slug})",
    }


def _serving(rows: list[dict]):
    """A GET that pages the live owed set from *rows*."""
    requested: list[str] = []

    def get(_self, endpoint):
        requested.append(endpoint)
        query = dict(parse_qsl(endpoint.partition("?")[2]))
        assert query["set"] == "owed"
        offset, limit = int(query["offset"]), int(query["limit"])
        page = rows[offset:offset + limit]
        return {"rows": page, "has_more": offset + len(page) < len(rows)}

    return get, requested


def _summary(*, applied: bool, owed_rows: list[dict], owed_total: int | None = None) -> dict:
    owed_total = len(owed_rows) if owed_total is None else owed_total
    empty = {name: _block([], name=name) for name in contract_registry.CARRY_SETS}
    return {
        "repo_id": _REPO_ID,
        "repo_name": "acme-api",
        "from_generation": 4,
        "to_generation": 5,
        "applied": applied,
        "run_id": 11 if applied else None,
        "boundary_changed": False,
        "indexer_changed": False,
        "files": {
            "admitted": 1204, "previous_admitted": 1180, "unchanged": 1041, "changed": 91,
            "metadata_only": 12, "renamed": 6, "new": 54, "retired": 30,
        },
        "review": {
            "prior_terminal_attempts": 301,
            "kept": 248,
            "refused": {
                "total": 53,
                "by_reason": {"content_changed": 31, "anchor_changed": 14, "renamed": 4,
                              "obligations_grew": 3, "retired": 1},
            },
            "kept_pending_rebind": 0,
            "owed": {"total": owed_total, "new": 1, "unclassified": 1, "finding_not_current": 0},
        },
        "dependents": {"total": 0},
        "leads": {"carried": 5, "stale": 2},
        "threat_model": {
            "generation": 4, "current": False, "carried_from_generation": None,
            "carry_allowed": True, "carry_refusal": None,
        },
        "findings": {
            "stale_total": 3,
            "by_reason": {"cited_source_unchanged": 2, "cited_source_changed": 1,
                          "cited_file_removed": 0, "binding_invalid": 0},
        },
        "stale_planning_artifacts": [
            "tools/analysis-state/architecture/3/4/call-graph.json",
        ],
        "variants_stale": 2,
        "fuzz_stale": 0,
        "sets": {
            **empty,
            "refused": _block(
                [{"file_id": 9, "file_path": "src/auth/login.py", "origin_queue_item_id": 40,
                  "reason": "content_changed", "detail": {"from_file_hash": "a" * 64}}],
                total=53, name="refused",
            ),
            "owed": _block(owed_rows, total=owed_total, name="owed"),
            "findings": _block(
                [{"slug": "VA-001", "reason": "cited_source_unchanged", "severity": "high",
                  "verification_status": "confirmed", "bound_generation": 4,
                  "cited_path": "src/parser.py"}],
                total=3, name="findings",
            ),
        },
    }


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        base_url="http://example.test", engagement_key="eng", engagement_dir=str(tmp_path),
    )


def _args(**overrides) -> SimpleNamespace:
    base = {
        "engagement_dir": "",
        "repo_id": _REPO_ID,
        "from_generation": None,
        "dry_run": False,
        "list_set": None,
        "reason": None,
        "limit": None,
        "offset": None,
        "as_json": False,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _install(monkeypatch, tmp_path: Path, client_class) -> None:
    monkeypatch.setattr(code_carry, "AssessmentClient", client_class)
    monkeypatch.setattr(code_carry, "load_config", lambda _engagement_dir: _cfg(tmp_path))


def test_a_preview_prints_every_set_counted_and_writes_labelled_artifacts(
    monkeypatch, tmp_path, capsys
):
    posted: list[tuple[str, dict, dict]] = []
    owed = [_owed_row(21, "src/api/routes.py"), _owed_row(22, "src/api/new.py", new=True)]

    get, _requested = _serving(owed)

    class Client(StubClient):
        def post(self, endpoint, payload, **options):
            posted.append((endpoint, payload, options))
            return _summary(applied=False, owed_rows=owed)

    Client.get = get

    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(dry_run=True, from_generation=4))

    assert [(endpoint, payload) for endpoint, payload, _ in posted] == [
        (f"code/repos/{_REPO_ID}/carry", {"dry_run": True, "from_generation": 4})
    ]
    # The preview evaluates the whole repository: the aggregate budget, not the default.
    assert posted[0][2]["read_timeout"] == code_carry.AGGREGATE_READ_TIMEOUT_SECONDS
    out = capsys.readouterr().out
    assert "generation 4 -> 5 (preview: nothing carried yet)" in out
    for label, count in (
        ("unchanged", "1,041"), ("changed", "91"), ("metadata-only", "12"), ("renamed", "6"),
        ("new", "54"), ("retired", "30"), ("kept", "248"), ("refused", "53"), ("owed", "2"),
    ):
        assert any(
            line.split()[:2] == [label, count] for line in out.splitlines()
        ), (label, count, out)
    for name in ("unchanged", "metadata_only", "refused", "owed", "findings"):
        assert f"--list {name}" in out
    assert "content_changed 31 | anchor_changed 14" in out
    # A sample names how much it left out and the read for the rest.
    assert "52 more not shown: vigil assess code-carry" in out
    assert "cited_source_unchanged 2 | cited_source_changed 1" in out
    assert f"threat-model {_REPO_ID} --carried-from 4" in out
    assert "2 variant receipt(s)" in out
    # Next applies the preview.
    assert f"vigil assess code-carry --repo-id {_REPO_ID} --from-generation 4" in out.split("Next:")[1]

    directory = tmp_path / "tools" / "analysis-state" / "refresh" / str(_REPO_ID) / "5"
    written = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    assert written["preview"] is True and written["applied"] is False
    assert written["files"]["metadata_only"] == 12
    assert json.loads((directory / "owed-queue.json").read_text(encoding="utf-8")) == [
        {"repo_id": _REPO_ID, "file_id": 21, "file_path": "src/api/routes.py"},
        {"repo_id": _REPO_ID, "file_id": 22, "file_path": "src/api/new.py"},
    ]


def test_an_apply_reads_every_owed_row_and_names_the_queue_it_wrote(
    monkeypatch, tmp_path, capsys
):
    sample = [_owed_row(100 + index, f"src/f{index}.py") for index in range(10)]
    everything = [_owed_row(100 + index, f"src/f{index}.py") for index in range(2500)]
    requested: list[str] = []

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            assert payload == {"dry_run": False}
            return _summary(applied=True, owed_rows=sample, owed_total=len(everything))

        def get(self, endpoint):
            requested.append(endpoint)
            query = dict(parse_qsl(endpoint.partition("?")[2]))
            offset, limit = int(query["offset"]), int(query["limit"])
            page = everything[offset:offset + limit]
            return {"rows": page, "has_more": offset + len(page) < len(everything)}

    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args())

    assert [dict(parse_qsl(endpoint.partition("?")[2])) for endpoint in requested] == [
        {"set": "owed", "from_generation": "4", "limit": str(contract_registry.MAX_CARRY_PAGE),
         "offset": "0"},
        {"set": "owed", "from_generation": "4", "limit": str(contract_registry.MAX_CARRY_PAGE),
         "offset": str(contract_registry.MAX_CARRY_PAGE)},
    ]
    owed_path = tmp_path / "tools" / "analysis-state" / "refresh" / str(_REPO_ID) / "5" / "owed-queue.json"
    queued = json.loads(owed_path.read_text(encoding="utf-8"))
    assert [item["file_id"] for item in queued] == [row["file_id"] for row in everything]
    summary = json.loads((owed_path.parent / "summary.json").read_text(encoding="utf-8"))
    assert summary["preview"] is False and summary["run_id"] == 11
    out = capsys.readouterr().out
    assert "applied, run 11" in out
    assert f"Owed queue (2,500 file(s)): {owed_path}" in out
    assert f"vigil assess code-dispatch queue {owed_path}" in out.split("Next:")[1]


def test_the_owed_queue_is_exactly_what_code_dispatch_queue_accepts(monkeypatch, tmp_path):
    """Fed through `code-dispatch queue`'s own reader and normalizer, unchanged."""
    owed = [_owed_row(21, "src/api/routes.py"), _owed_row(22, "src/api/new.py", new=True)]
    _summary_path, owed_path = code_carry.write_refresh_artifacts(
        tmp_path, _summary(applied=True, owed_rows=owed), owed,
    )
    submitted: list[dict] = []

    def capture(_cfg, **kwargs):
        submitted.append(kwargs)

    monkeypatch.setattr(code_dispatch, "submit_queue_items", capture)
    code_dispatch._queue(_cfg(tmp_path), str(owed_path))

    (call,) = submitted
    assert call["mode"] == "initial"
    assert call["command_name"] == "code-dispatch queue"
    assert [item["file_id"] for item in call["normalized_items"]] == [21, 22]
    # No priority: the backend fills each file's stored analysis_priority.
    assert all("priority" not in item for item in call["normalized_items"])


def test_a_list_pages_one_set_by_its_reason(monkeypatch, tmp_path, capsys):
    requested: list[str] = []

    class Client(StubClient):
        def get(self, endpoint):
            requested.append(endpoint)
            return {
                "repo_id": _REPO_ID, "from_generation": 4, "to_generation": 5,
                "applied": False, "run_id": None, "set": "refused",
                "reason": "anchor_changed", "total": 14, "offset": 10, "limit": 2,
                "count": 2, "has_more": True,
                "rows": [
                    {"file_id": 9, "file_path": "src/auth/login.py", "reason": "anchor_changed",
                     "detail": {"anchor_file_id": 12, "anchor_change": "changed"}},
                    {"file_id": 10, "file_path": "src/auth/session.py",
                     "reason": "anchor_changed", "detail": {"anchor_file_id": 12}},
                ],
            }

    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(list_set="refused", reason="anchor_changed", limit=2, offset=10))

    assert [dict(parse_qsl(endpoint.partition("?")[2])) for endpoint in requested] == [
        {"set": "refused", "reason": "anchor_changed", "limit": "2", "offset": "10"}
    ]
    out = capsys.readouterr().out
    assert "refused reason=anchor_changed (rows 11-12 of 14; preview: not applied)" in out
    assert "src/auth/login.py" in out and '"anchor_change":"changed"' in out
    # The next page keeps every filter of this one.
    assert (
        f"More rows: vigil assess code-carry --repo-id {_REPO_ID} --from-generation 4 "
        "--list refused --reason anchor_changed --limit 2 --offset 12"
    ) in out


def test_a_list_of_findings_filters_by_stale_reason_and_emits_json(
    monkeypatch, tmp_path, capsys
):
    requested: list[str] = []
    page = {"set": "findings", "total": 2, "rows": [], "has_more": False}

    class Client(StubClient):
        def get(self, endpoint):
            requested.append(endpoint)
            return page

    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(list_set="findings", reason="cited_source_unchanged", as_json=True))

    assert dict(parse_qsl(requested[0].partition("?")[2]))["reason"] == "cited_source_unchanged"
    assert json.loads(capsys.readouterr().out) == page


@pytest.mark.parametrize(
    ("overrides", "named"),
    [
        ({"list_set": "findings", "reason": "renamed"}, "cited_source_unchanged"),
        ({"list_set": "refused", "reason": "cited_source_changed"}, "content_changed"),
        ({"list_set": "kept", "reason": "renamed"}, "--list refused"),
        ({"reason": "renamed"}, "--reason requires --list"),
        ({"offset": 5}, "--offset requires --list"),
        ({"list_set": "owed", "dry_run": True}, "--dry-run"),
    ],
)
def test_a_misplaced_option_is_refused_naming_what_it_takes(overrides, named, capsys):
    with pytest.raises(SystemExit) as excinfo:
        code_carry._refuse_misplaced_options(_args(**overrides))
    assert excinfo.value.code == 2
    assert named in capsys.readouterr().err


def test_the_parser_offers_every_set_and_every_reason_vocabulary():
    parser = argparse.ArgumentParser()
    code_carry.register(parser.add_subparsers())
    command = parser._subparsers._group_actions[0].choices["code-carry"]
    actions = {
        flag: action for action in command._actions for flag in action.option_strings
    }
    assert tuple(actions["--list"].choices) == contract_registry.CARRY_SETS
    assert set(actions["--reason"].choices) == {
        *contract_registry.CARRY_REFUSAL_REASONS, *contract_registry.OWED_REASONS,
        *contract_registry.CODE_SNAPSHOT_STALE_REASONS,
    }


def test_every_query_parameter_the_carry_read_sends_is_declared():
    """A parameter the route does not declare is refused by the declared-query route class.

    Mounting the router on a throwaway app and reading its OpenAPI document holds
    the CLI's query strings to the real route, and the backend's set and reason
    vocabularies to the CLI mirrors.
    """
    from fastapi import FastAPI

    from app.api.code_analysis import router as code_analysis_router

    probe = FastAPI()
    probe.include_router(code_analysis_router)
    route = next(
        operations["get"]
        for path, operations in probe.openapi()["paths"].items()
        if path.endswith("/repos/{repo_id}/carry") and "get" in operations
    )
    parameters = {parameter["name"]: parameter for parameter in route.get("parameters", ())}
    sent = {
        key
        for key, _value in parse_qsl(
            code_carry.carry_page_endpoint(
                _REPO_ID, "refused", from_generation=4, reason="renamed", limit=25, offset=50,
            ).partition("?")[2]
        )
    }
    assert sent <= set(parameters), sorted(sent - set(parameters))

    def enum(name: str) -> set[str]:
        schema = parameters[name]["schema"]
        options = schema.get("anyOf") or [schema]
        return {value for option in options for value in option.get("enum", ())}

    assert enum("set") == set(contract_registry.CARRY_SETS)
    assert enum("reason") == {
        *contract_registry.CARRY_REFUSAL_REASONS, *contract_registry.OWED_REASONS,
        *contract_registry.CODE_SNAPSHOT_STALE_REASONS,
    }
    assert parameters["limit"]["schema"]["maximum"] == contract_registry.MAX_CARRY_PAGE


def test_an_apply_queues_the_live_owed_set_even_when_the_summary_sample_looks_whole(
    monkeypatch, tmp_path
):
    """An idempotent re-apply returns the recorded run; the owed queue still comes from the live read."""
    recorded_sample = [_owed_row(21, "src/api/routes.py")]
    live = [_owed_row(21, "src/api/routes.py"), _owed_row(30, "src/api/late.py")]
    get, requested = _serving(live)

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return _summary(applied=True, owed_rows=recorded_sample)

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args())

    assert requested, "the owed set must be paged live"
    owed_path = tmp_path / "tools" / "analysis-state" / "refresh" / str(_REPO_ID) / "5" / "owed-queue.json"
    assert [item["file_id"] for item in json.loads(owed_path.read_text(encoding="utf-8"))] == [21, 30]


def test_a_kept_file_whose_finding_is_not_current_is_owed_its_rebind_and_not_queued(
    monkeypatch, tmp_path, capsys
):
    owed = [
        _owed_row(21, "src/api/routes.py"),
        _pending_rebind_row(40, "src/auth/login.py", "VA-007"),
    ]
    summary = _summary(applied=True, owed_rows=owed)
    summary["review"]["kept_pending_rebind"] = 1
    summary["review"]["owed"]["finding_not_current"] = 1
    get, _requested = _serving(owed)

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args())

    directory = tmp_path / "tools" / "analysis-state" / "refresh" / str(_REPO_ID) / "5"
    # The rebind or re-verify clears it, not a queued attempt.
    assert json.loads((directory / "owed-queue.json").read_text(encoding="utf-8")) == [
        {"repo_id": _REPO_ID, "file_id": 21, "file_path": "src/api/routes.py"},
    ]
    out = capsys.readouterr().out
    kept_line = next(line for line in out.splitlines() if line.split()[:1] == ["kept"])
    assert "1 pending finding rebind" in kept_line
    owed_line = next(line for line in out.splitlines() if line.split()[:1] == ["owed"])
    assert "no accounted terminal attempt" in owed_line
    assert "finding not current 1" in owed_line
    assert "finding_not_current" in out and "vigil assess finding rebind VA-007" in out
    assert "Owed queue (1 file(s);" in out
    next_steps = out.split("Next:")[1]
    assert "--list owed" in next_steps and "finding rebind" in next_steps


def test_a_refusal_reason_the_summary_counts_is_never_dropped(monkeypatch, tmp_path, capsys):
    summary = _summary(applied=False, owed_rows=[])
    summary["review"]["refused"]["by_reason"] = {"index_unrecorded": 40, "content_changed": 2}
    get, _requested = _serving([])

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(dry_run=True))

    out = capsys.readouterr().out
    assert "index_unrecorded 40" in out and "content_changed 2" in out


def test_a_threat_model_refusal_names_every_blocking_file_set_and_its_next_step(
    monkeypatch, tmp_path, capsys
):
    summary = _summary(applied=False, owed_rows=[])
    summary["threat_model"].update(
        carry_allowed=False,
        carry_refusal={
            "reason": "unclassified_files",
            "unclassified_files": {
                "total": 3,
                "rows": [
                    {"file_id": 7, "file_path": "src/api/new.py", "change": "new"},
                    {"file_id": 8, "file_path": "src/api/routes.py", "change": "changed"},
                ],
                "rows_omitted": 1,
                "full_list": "vigil assess code-carry --repo-id 3 --from-generation 4 --list owed",
            },
            "next": "Dispatch the code-architect to classify the changed, new and renamed files.",
        },
    )
    get, _requested = _serving([])

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(dry_run=True))

    line = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("Threat model:"))
    assert "unclassified_files" in line and "still unclassified" in line
    assert "src/api/new.py (new)" in line and "src/api/routes.py (changed)" in line
    assert "1 more (list: vigil assess code-carry --repo-id 3 --from-generation 4 --list owed)" in line
    assert "Dispatch the code-architect to classify" in line


def test_a_threat_model_with_none_on_record_never_names_generation_none(
    monkeypatch, tmp_path, capsys
):
    summary = _summary(applied=False, owed_rows=[])
    summary["threat_model"].update(
        generation=None, carry_allowed=False,
        carry_refusal={
            "reason": "model_not_from_generation", "recorded_generation": None,
        },
    )
    get, _requested = _serving([])

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(dry_run=True))

    out = capsys.readouterr().out
    assert "None" not in out
    assert "Threat model: none recorded" in out


def test_an_earlier_generation_without_recorded_index_or_tiers_reads_unknown(
    monkeypatch, tmp_path, capsys
):
    """A null `indexer_changed` is not an unchanged indexer, and a tier_unrecorded
    threat-model refusal says why it cannot tell."""
    summary = _summary(applied=False, owed_rows=[])
    summary["indexer_changed"] = None
    summary["index_unrecorded"] = {
        "cause": "predates_recording", "missing": ["structural_index", "tier_stamp"],
    }
    summary["threat_model"].update(
        carry_allowed=False,
        carry_refusal={
            "reason": "tier_unrecorded",
            "unstamped_files": {
                "total": 1,
                "rows": [{"file_id": 8, "file_path": "src/api/routes.py", "change": "changed"}],
                "rows_omitted": 0,
            },
            "next": "Dispatch the code-architect to re-attest the threat model.",
        },
    )
    get, _requested = _serving([])

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(dry_run=True))

    out = capsys.readouterr().out
    boundary = next(line for line in out.splitlines() if line.startswith("Boundary:"))
    assert "Indexer: unknown" in boundary and "predates index and tier recording" in boundary
    assert "missing: structural_index, tier_stamp" in boundary
    line = next(line for line in out.splitlines() if line.startswith("Threat model:"))
    assert "tier_unrecorded" in line and "predates tier stamping" in line
    assert "unstamped files 1: src/api/routes.py (changed)" in line


def test_a_replaced_generation_that_never_synced_its_index_is_not_called_pre_upgrade(
    monkeypatch, tmp_path, capsys
):
    summary = _summary(applied=False, owed_rows=[])
    summary["indexer_changed"] = None
    summary["index_unrecorded"] = {"cause": "index_never_synced", "missing": ["structural_index"]}
    get, _requested = _serving([])

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args(dry_run=True))

    boundary = next(
        line for line in capsys.readouterr().out.splitlines() if line.startswith("Boundary:")
    )
    assert "replaced without syncing a structural index" in boundary
    assert "predates" not in boundary


def test_a_kept_finding_review_no_rebind_can_clear_is_queued_for_review(tmp_path):
    rows = [
        _pending_rebind_row(5, "src/parser.py", "VA-001"),
        {**_owed_row(6, "src/lapsed.py"), "next": "re-review src/lapsed.py with ..."},
    ]
    assert [item["file_id"] for item in code_carry.owed_queue_items(rows)] == [6]


def test_a_done_review_that_does_not_count_is_owed_a_reanalysis_and_never_queued(
    monkeypatch, tmp_path, capsys
):
    reanalysis = [
        {
            **_owed_row(20 + index, f"src/lapsed_{index}.py"),
            "owed_reason": "reanalysis_required",
            "current_queue_item_id": 90 + index,
            "next": f"vigil assess code-dispatch reanalyze <file holding [{{\"file_id\": {20 + index}}}]>",
        }
        for index in range(7)
    ]
    rows = [_owed_row(7, "src/api/new.py", new=True), *reanalysis]
    summary = _summary(applied=True, owed_rows=rows)
    summary["review"]["owed"]["reanalysis_required"] = len(reanalysis)
    get, _requested = _serving(rows)

    class Client(StubClient):
        def post(self, endpoint, payload, **_options):
            return summary

    Client.get = get
    _install(monkeypatch, tmp_path, Client)
    code_carry.run(_args())

    out = capsys.readouterr().out
    owed_queue = json.loads(
        (code_carry.refresh_state_dir(tmp_path, _REPO_ID, 5) / "owed-queue.json").read_text()
    )
    assert [item["file_id"] for item in owed_queue] == [7]
    assert "not queued: 7 reanalysis_required" in out
    full_list = (
        f"vigil assess code-carry --repo-id {_REPO_ID} --from-generation 4 --list owed "
        "--reason reanalysis_required"
    )
    assert f"list: {full_list}" in out
    assert "src/lapsed_0.py: vigil assess code-dispatch reanalyze" in out
    assert "src/lapsed_6.py:" not in out
    assert f"2 more not shown: {full_list}" in out
