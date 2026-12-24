"""CLI-boundary guards for `vigil assess finding update`.

Two defects live here, both of the same family — a write that reports success
while the thing it claimed to write is not what landed:

  * `--details-inline {"impact": ""}` returned HTTP 200 and bumped row_version
    while the content stayed put, because the backend details merge discards
    null/""/[]/{} values. A rendered submission kept a dead `**Run:** bash poc.sh`
    line long after an update had reported clearing it. The rejection lives at the
    CLI, not in the merge: `merge_findings` deliberately relies on the empty-drop,
    and a naive-merge experiment passed the whole backend suite, so a change there
    would not be caught by CI.
  * `--evidence-ref` accepted a URL / composite / prose ref with no complaint,
    while `finding record` had warned about exactly those shapes for a while. The
    check WARNs and lets the write land — blocking an update mid-hunt risks losing
    work, and report-readiness is the terminal backstop.
"""
from __future__ import annotations

import argparse

import pytest

from assess.commands import update_finding
from _fake_client import StubClient


class _Cfg:
    def __init__(self, engagement_dir: str) -> None:
        self.engagement_dir = engagement_dir
        self.base_url = "http://backend.invalid"
        self.engagement_key = "test-eng"


class _FakeClient(StubClient):
    def __init__(self) -> None:
        self.patches: list[tuple[str, dict]] = []

    def get(self, path: str) -> dict:
        return {"slug": path.split("/", 1)[-1], "row_version": 3}

    def patch(self, path: str, payload: dict) -> dict:
        self.patches.append((path, payload))
        return {
            "finding": {
                "slug": path.split("/", 1)[-1],
                "row_version": 4,
            }
        }


def _parse(argv: list[str], engagement_dir: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    update_finding.register(sub)
    args = parser.parse_args(argv)
    args.engagement_dir = engagement_dir
    return args


def _install(monkeypatch, tmp_path, fake: _FakeClient) -> None:
    monkeypatch.setattr(update_finding, "load_config", lambda *a, **k: _Cfg(str(tmp_path)))
    monkeypatch.setattr(update_finding, "AssessmentClient", lambda *a, **k: fake)


# -- Defect: --details-inline empty values silently no-op ----------------------


@pytest.mark.parametrize(
    "inline",
    [
        '{"impact": ""}',
        '{"run": null}',
        '{"references": []}',
        '{"poc_request": {}}',
        '{"evidence": "real", "impact": ""}',  # partial silent failure
    ],
)
def test_details_inline_empty_value_is_rejected_not_silently_dropped(
    tmp_path, monkeypatch, capsys, inline
):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["update", "VA-001", "--details-inline", inline], str(tmp_path))

    with pytest.raises(SystemExit) as exc:
        update_finding.run(args)

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "silently discarded" in err
    assert "--details-replace" in err  # names the mechanism that DOES clear a key
    # Nothing was written: no PATCH, so no phantom row_version bump.
    assert fake.patches == []


def test_details_inline_with_content_still_patches(tmp_path, monkeypatch, capsys):
    """The guard is a no-op detector, not a tax on every details update."""
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["update", "VA-001", "--details-inline", '{"impact": "PII disclosure."}'],
        str(tmp_path),
    )

    update_finding.run(args)
    capsys.readouterr()

    assert len(fake.patches) == 1
    assert fake.patches[0][1]["details"] == {"impact": "PII disclosure."}


def test_details_replace_may_still_clear_a_key_with_an_empty_value(
    tmp_path, monkeypatch, capsys
):
    """--details-replace overwrites the object wholesale — an empty value is real there.

    This is the documented, verified way to clear a details key, so the guard must
    not take it away.
    """
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "update", "VA-001",
            "--details-inline", '{"evidence": "kept", "run": ""}',
            "--details-replace",
            "--expected-row-version", "3",
        ],
        str(tmp_path),
    )

    update_finding.run(args)
    capsys.readouterr()

    assert len(fake.patches) == 1
    payload = fake.patches[0][1]
    assert payload["details_mode"] == "replace"
    assert payload["details"] == {"evidence": "kept", "run": ""}


def test_payload_file_details_merge_is_guarded_too(tmp_path, monkeypatch, capsys):
    """The payload-file door reaches the same merge, so it gets the same guard."""
    payload_file = tmp_path / "patch.json"
    payload_file.write_text(
        '{"details": {"impact": ""}, "expected_row_version": 3}', encoding="utf-8"
    )
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["update", "VA-001", "--payload-file", str(payload_file)], str(tmp_path)
    )

    with pytest.raises(SystemExit):
        update_finding.run(args)

    assert "silently discarded" in capsys.readouterr().err
    assert fake.patches == []


# -- Defect: evidence_ref shape unchecked on the update path -------------------


@pytest.mark.parametrize(
    ("ref", "marker"),
    [
        ("scans/a.txt;scans/b.txt", "is not a single engagement-local path"),
        ("command-runs 56052/56054/56060", "is not a single engagement-local path"),
        ("https://example.test/proof", "is a URL, not a registered artifact path"),
        ("see the notes", "is not a single engagement-local path"),
        ("scans/does-not-exist.txt", "looks like a path but nothing exists there"),
        ("scans/acme-*.json", "contains glob characters"),
        ("notes/{a,b}.md", "is a brace list"),
        ("notes/a.md, notes/b.md", "joins several paths with a comma"),
        ("notes/a.md - verified the guard", "has a prose tail"),
    ],
)
def test_malformed_evidence_ref_warns_and_still_writes(
    tmp_path, monkeypatch, capsys, ref, marker
):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["update", "VA-001", "--evidence-ref", ref], str(tmp_path))

    update_finding.run(args)

    err = capsys.readouterr().err
    assert "finding update: warning" in err
    assert marker in err
    # HARNESS, NOT GATE: the update still lands.
    assert len(fake.patches) == 1
    assert fake.patches[0][1]["evidence_ref"] == ref


def test_existing_engagement_file_evidence_ref_is_silent(tmp_path, monkeypatch, capsys):
    (tmp_path / "scans").mkdir()
    (tmp_path / "scans" / "idor.txt").write_text("proof", encoding="utf-8")
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["update", "VA-001", "--evidence-ref", "scans/idor.txt"], str(tmp_path))

    update_finding.run(args)

    assert "warning" not in capsys.readouterr().err
    assert len(fake.patches) == 1


def test_directory_evidence_ref_is_written_with_a_final_export_warning(
    tmp_path, monkeypatch, capsys
):
    """The backend indexer accepts a directory (`vigil assess artifact register
    <dir>`), so the update proceeds; final submission export needs one file, so
    the same warning `finding record` prints is printed here.
    """
    (tmp_path / "scans" / "burp-capture").mkdir(parents=True)
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["update", "VA-001", "--evidence-ref", "scans/burp-capture"], str(tmp_path)
    )

    update_finding.run(args)

    err = capsys.readouterr().err
    assert "finding update: warning — evidence_ref 'scans/burp-capture' is a directory" in err
    assert "final submission export needs one file" in err
    assert len(fake.patches) == 1


def test_update_carries_editor_without_changing_author(tmp_path, monkeypatch):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["update", "VA-001", "--agent-id", "VERIFY-1",
                   "--details-inline", '{"steps_to_reproduce": "Replay the supported Acme API"}'], str(tmp_path))
    update_finding.run(args)
    assert fake.patches[0][1]["dispatch_agent_id"] == "VERIFY-1"
    assert "provenance" not in fake.patches[0][1]


@pytest.mark.parametrize("version", [None, 7])
def test_append_notes_preserves_explicit_version_without_reading_one(tmp_path, monkeypatch, version):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    def unexpected(*args):
        raise AssertionError("A commutative append does not read a row version")
    monkeypatch.setattr(fake, "get", unexpected)
    argv = ["update", "VA-001", "--notes", "Acme review completed"]
    if version is not None:
        argv += ["--expected-row-version", str(version)]
    update_finding.run(_parse(argv, str(tmp_path)))
    assert fake.patches[0][1].get("expected_row_version") == version


# -- What the backend fills in is named, never silent ---------------------------


class _EnvelopeClient(_FakeClient):
    def patch(self, path: str, payload: dict) -> dict:
        response = super().patch(path, payload)
        response["derived"] = [{
            "field": "details.kill_reason",
            "value": "The guard dominates.",
            "derived_from": "reason_text",
            "detail": "details.kill_reason was not supplied; stored the value of reason_text",
        }]
        response["advisories"] = [{"kind": "acme_advisory", "detail": "Acme advisory text."}]
        return response


def test_update_names_each_derived_value_and_advisory_on_stderr(
    tmp_path, monkeypatch, capsys
):
    fake = _EnvelopeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["update", "VA-001", "--notes", "Acme note"], str(tmp_path))

    update_finding.run(args)

    err = capsys.readouterr().err
    assert "finding update: VA-001: derived details.kill_reason" in err
    assert "finding update: VA-001: advisory [acme_advisory] Acme advisory text." in err


class _InvalidatingClient(_FakeClient):
    def patch(self, path: str, payload: dict) -> dict:
        response = super().patch(path, payload)
        response.update(verification_effect="invalidate", changed_axes=["severity"])
        return response


def test_update_names_the_verdict_effect_on_stderr(tmp_path, monkeypatch, capsys):
    fake = _InvalidatingClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["update", "VA-001", "--severity", "critical", "--reason", "r"], str(tmp_path))

    update_finding.run(args)

    captured = capsys.readouterr()
    assert (
        "finding update: VA-001 verdict effect invalidate (severity); verification "
        "is unreviewed"
    ) in captured.err
    assert "verdict effect" not in captured.out


def test_update_that_changes_nothing_says_so(tmp_path, monkeypatch, capsys):
    """The backend leaves a no-op patch unwritten (row_version kept) and marks it
    `unchanged`; the CLI names that on stderr so a restated value is never read
    as an edit."""
    fake = _FakeClient()
    fake.patch = lambda path, payload: {  # type: ignore[method-assign]
        "finding": {"slug": "VA-001", "row_version": 3},
        "unchanged": True,
    }
    _install(monkeypatch, tmp_path, fake)

    update_finding.run(_parse(["update", "VA-001", "--title", "Acme IDOR"], str(tmp_path)))

    err = capsys.readouterr().err
    assert "finding update: VA-001: no change" in err
    assert "row_version stays 3" in err
