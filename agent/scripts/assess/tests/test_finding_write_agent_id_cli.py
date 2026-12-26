"""Finding write verbs name the dispatch that made the write, and `link --intel`
stores only intel rows that exist, against the row version it read.

Claim review and corroboration exclude the dispatches a finding's transitions
name. A verifier skill tells specialists to merge, relocate, link and retract,
so each of those verbs takes ``--agent-id`` the way ``finding update`` does.
"""
from __future__ import annotations

import argparse

import pytest

from _fake_client import StubClient
from assess.commands import (
    link_finding,
    merge_finding,
    relocate_finding,
    retract_finding_claim,
)


class _Cfg:
    def __init__(self, engagement_dir: str) -> None:
        self.engagement_dir = engagement_dir
        self.base_url = "http://backend.invalid"
        self.engagement_key = "test-eng"


class _Backend(StubClient):
    def __init__(self, *, intel: dict | None = None) -> None:
        self.calls: list[tuple[str, str, dict | None]] = []
        self.events: list[dict] = []
        self.intel = intel or {}

    def get_engagement(self, endpoint: str, query: str = ""):
        assert endpoint == "intel/resolve"
        ids = [part.split("=", 1)[1] for part in query.split("&")]
        return [
            self.intel.get(
                raw, {"requested_id": raw, "resolution": "missing", "matches": []}
            )
            for raw in ids
        ]

    def get(self, endpoint: str):
        self.calls.append(("GET", endpoint, None))
        return {
            "slug": endpoint.split("/")[1],
            "summary": "The old Acme claim.",
            "details": {"related_intel_ids": [3]},
            "row_version": 7,
        }

    def _finding(self, method: str, endpoint: str, payload: dict | None) -> dict:
        self.calls.append((method, endpoint, payload))
        return {"finding": {"slug": endpoint.split("/")[1]}}

    def post(self, endpoint: str, payload: dict) -> dict:
        self.calls.append(("POST", endpoint, payload))
        if endpoint == "findings/merge":
            return {"target": {"slug": payload["target_slug"]}}
        return {"id": 1, **payload}

    def put(self, endpoint: str, payload: dict) -> dict:
        if endpoint.endswith("/root-cause"):
            self.calls.append(("PUT", endpoint, payload))
            return {"id": 1, "finding_slug": endpoint.split("/")[1], **payload}
        return self._finding("PUT", endpoint, payload)

    def patch(self, endpoint: str, payload: dict) -> dict:
        if "/links/" in endpoint:
            self.calls.append(("PATCH", endpoint, payload))
            return {"id": int(endpoint.rsplit("/", 1)[-1]), "finding_slug": endpoint.split("/")[1]}
        return self._finding("PATCH", endpoint, payload)

    def delete(self, endpoint: str) -> dict:
        self.calls.append(("DELETE", endpoint, None))
        return {"finding_slug": endpoint.split("/")[1], "cleared": 1}

    def post_event(self, payload: dict) -> dict:
        self.events.append(payload)
        return {}

    def sent(self, method: str) -> list[tuple[str, dict | None]]:
        return [(endpoint, payload) for m, endpoint, payload in self.calls if m == method]


def _run(module, monkeypatch, tmp_path, argv: list[str], backend: _Backend | None = None) -> _Backend:
    backend = backend or _Backend()
    monkeypatch.setattr(module, "load_config", lambda *a, **k: _Cfg(str(tmp_path)))
    monkeypatch.setattr(module, "AssessmentClient", lambda *a, **k: backend)
    parser = argparse.ArgumentParser()
    module.register(parser.add_subparsers())
    args = parser.parse_args(argv)
    args.engagement_dir = str(tmp_path)
    module.run(args)
    return backend


def test_merge_sends_the_merging_dispatch(tmp_path, monkeypatch, capsys):
    backend = _run(
        merge_finding, monkeypatch, tmp_path,
        ["merge", "VA-002", "VA-001", "same root cause", "--agent-id", "VERIFY-B"],
    )

    (_, payload), = backend.sent("POST")
    assert payload["dispatch_agent_id"] == "VERIFY-B"
    assert backend.events[0]["agent_name"] == "VERIFY-B"


def test_merge_without_an_agent_id_sends_no_attribution(tmp_path, monkeypatch, capsys):
    backend = _run(merge_finding, monkeypatch, tmp_path, ["merge", "VA-002", "VA-001", "dup"])

    (_, payload), = backend.sent("POST")
    assert "dispatch_agent_id" not in payload


def test_relocate_sends_the_relocating_dispatch(tmp_path, monkeypatch, capsys):
    backend = _run(
        relocate_finding, monkeypatch, tmp_path,
        ["relocate", "VA-001", "--canonical-location", "https://acme.example/v2",
         "--reason", "moved", "--expected-row-version", "4", "--agent-id", "VERIFY-B"],
    )

    (_, payload), = backend.sent("PUT")
    assert payload["dispatch_agent_id"] == "VERIFY-B"


def test_retract_claim_sends_the_editing_dispatch(tmp_path, monkeypatch, capsys):
    backend = _run(
        retract_finding_claim, monkeypatch, tmp_path,
        ["retract-claim", "VA-001", "--replacement-summary", "The corrected Acme claim.",
         "--reason", "over-stated", "--agent-id", "VERIFY-B"],
    )

    (_, payload), = backend.sent("PATCH")
    assert payload["dispatch_agent_id"] == "VERIFY-B"


@pytest.mark.parametrize(
    ("argv", "method"),
    [
        (["--root-cause", "VA-009"], "PUT"),
        (["--target-kind", "finding", "--target-ref", "VA-009"], "POST"),
        (["--link-id", "5", "--retire"], "PATCH"),
    ],
)
def test_link_carries_the_dispatch_as_provenance_agent_id(
    tmp_path, monkeypatch, capsys, argv, method
):
    backend = _run(
        link_finding, monkeypatch, tmp_path,
        ["link", "VA-001", *argv, "--agent-id", "VERIFY-B"],
    )

    (_, payload), = backend.sent(method)
    assert payload["provenance"]["agent_id"] == "VERIFY-B"


def test_clearing_a_root_cause_names_the_dispatch(tmp_path, monkeypatch, capsys):
    backend = _run(
        link_finding, monkeypatch, tmp_path,
        ["link", "VA-001", "--clear-root-cause", "--agent-id", "VERIFY-B"],
    )

    (endpoint, _), = backend.sent("DELETE")
    assert endpoint == "findings/VA-001/root-cause?dispatch_agent_id=VERIFY-B"


def test_link_agent_id_contradicting_the_provenance_is_refused(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit):
        _run(
            link_finding, monkeypatch, tmp_path,
            ["link", "VA-001", "--root-cause", "VA-009", "--agent-id", "VERIFY-B",
             "--provenance-inline", '{"agent_id": "HUNT-A"}'],
        )

    assert "--agent-id" in capsys.readouterr().err


def _resolved(raw: str, entity_type: str = "note") -> dict:
    return {
        "requested_id": int(raw),
        "resolution": "resolved",
        "matches": [{"id": int(raw), "entity_type": entity_type, "title": "Acme note",
                     "summary": "", "status": "active"}],
    }


def test_link_intel_stores_resolved_ids_against_the_row_version_it_read(
    tmp_path, monkeypatch, capsys
):
    backend = _Backend(intel={"12": _resolved("12")})

    _run(
        link_finding, monkeypatch, tmp_path,
        ["link", "VA-001", "--intel", "12", "--agent-id", "VERIFY-B"],
        backend,
    )

    (_, payload), = backend.sent("PATCH")
    assert payload["details"] == {"related_intel_ids": [3, 12]}
    assert payload["expected_row_version"] == 7
    assert payload["dispatch_agent_id"] == "VERIFY-B"


@pytest.mark.parametrize("raw", ["404", "acme-note"])
def test_link_intel_refuses_an_id_that_names_no_intel_row(
    tmp_path, monkeypatch, capsys, raw
):
    backend = _Backend(intel={"12": _resolved("12")})
    if not raw.isdigit():
        backend.intel[raw] = {"requested_id": raw, "resolution": "unsupported", "matches": []}

    with pytest.raises(SystemExit):
        _run(link_finding, monkeypatch, tmp_path,
             ["link", "VA-001", "--intel", "12", "--intel", raw], backend)

    err = capsys.readouterr().err
    assert raw in err and "intel list --q" in err
    assert backend.sent("PATCH") == []


def test_link_intel_names_every_row_an_ambiguous_id_could_mean(tmp_path, monkeypatch, capsys):
    backend = _Backend(intel={"12": {
        "requested_id": 12,
        "resolution": "ambiguous",
        "matches": [
            {"id": 12, "entity_type": "note", "title": "Acme note", "summary": "", "status": "active"},
            {"id": 12, "entity_type": "cve", "title": "CVE-2026-0001", "summary": "", "status": "active"},
        ],
    }})

    _run(link_finding, monkeypatch, tmp_path, ["link", "VA-001", "--intel", "12"], backend)

    assert backend.sent("PATCH")
    err = capsys.readouterr().err
    assert "note" in err and "cve" in err and "12" in err
