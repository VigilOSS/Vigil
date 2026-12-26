"""CLI tests for the generalized `vigil assess finding link` generic-link mode.

Covers the P1-C addition: a generic typed link (POST /findings/{slug}/links)
via --link-kind / --target-kind / --target-id / --target-ref, in addition to
the existing root-cause and intel modes. The unblock path (--link-kind
unblocked_by) is the first-class use. Backend + runtime are stubbed.
"""
from __future__ import annotations

import argparse

import pytest

from assess.commands import link_finding
from _fake_client import StubClient
class _Cfg:
    def __init__(self, engagement_dir: str) -> None:
        self.engagement_dir = engagement_dir
        self.base_url = "http://backend.invalid"
        self.engagement_key = "test-eng"


class _FakeClient(StubClient):
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.puts: list[tuple[str, dict]] = []
        self.patches: list[tuple[str, dict]] = []

    def post(self, endpoint: str, payload: dict) -> dict:
        self.posts.append((endpoint, payload))
        return {"id": len(self.posts), **payload}

    def put(self, endpoint: str, payload: dict) -> dict:
        self.puts.append((endpoint, payload))
        return {
            "id": len(self.puts),
            "finding_slug": endpoint.split("/")[1],
            **payload,
        }

    def patch(self, endpoint: str, payload: dict) -> dict:
        self.patches.append((endpoint, payload))
        slug = endpoint.split("/")[1]
        if "/links/" not in endpoint:
            return {"finding": {"slug": slug}}
        return {
            "id": int(endpoint.rsplit("/", 1)[-1]),
            "finding_slug": slug,
            **payload,
        }

    def delete(self, endpoint: str) -> dict:
        return {"finding_slug": endpoint.split("/")[1], "cleared": 1}

    def get_engagement(self, endpoint: str, query: str = ""):
        assert endpoint == "intel/resolve"
        return [
            {"requested_id": int(part.split("=", 1)[1]), "resolution": "resolved",
             "matches": [{"id": int(part.split("=", 1)[1]), "entity_type": "note"}]}
            for part in query.split("&")
        ]

    def get(self, endpoint: str):
        return {"slug": endpoint.split("/")[1], "details": {}}


def _parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    link_finding.register(sub)
    return parser


def _parse(argv: list[str], engagement_dir: str) -> argparse.Namespace:
    args = _parser().parse_args(argv)
    args.engagement_dir = engagement_dir
    return args


def _install(monkeypatch, tmp_path, fake: _FakeClient) -> None:
    monkeypatch.setattr(link_finding, "load_config", lambda *a, **k: _Cfg(str(tmp_path)))
    monkeypatch.setattr(link_finding, "AssessmentClient", lambda *a, **k: fake)


def test_generic_unblocked_by_posts_to_links(tmp_path, monkeypatch, capsys):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "link", "VA-070",
            "--link-kind", "unblocked_by",
            "--target-kind", "finding",
            "--target-ref", "VA-071",
            "--reason", "VA-071 yields the admin session",
        ],
        str(tmp_path),
    )
    link_finding.run(args)
    capsys.readouterr()

    assert fake.puts == []  # generic mode does NOT touch the root-cause PUT route
    endpoint, payload = fake.posts[0]
    assert endpoint == "findings/VA-070/links"
    assert payload["link_kind"] == "unblocked_by"
    assert payload["target_kind"] == "finding"
    assert payload["target_ref"] == "VA-071"
    assert payload["target_id"] is None
    assert payload["notes"] == "VA-071 yields the admin session"


def test_generic_link_rejects_response_without_link_id(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    fake.post = lambda _endpoint, payload: dict(payload)
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "link", "VA-070",
            "--link-kind", "related",
            "--target-kind", "finding",
            "--target-ref", "VA-071",
        ],
        str(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)

    assert exc.value.code == 1
    assert "do not retry automatically" in capsys.readouterr().err


def test_generic_link_uses_reason_as_the_only_relationship_explanation_flag(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "link", "VA-070",
            "--link-kind", "related",
            "--target-kind", "finding",
            "--target-ref", "VA-071",
            "--reason", "Both findings exercise the same missing authorization check.",
        ],
        str(tmp_path),
    )

    link_finding.run(args)
    capsys.readouterr()

    assert fake.posts[0][1]["notes"] == (
        "Both findings exercise the same missing authorization check."
    )


def test_generic_link_rejects_removed_note_flag_with_reason_guidance(capsys):
    with pytest.raises(SystemExit) as exc:
        _parser().parse_args(
            [
                "link", "VA-070",
                "--link-kind", "related",
                "--target-kind", "finding",
                "--target-ref", "VA-071",
                "--note", "old shape",
            ]
        )

    assert exc.value.code == 2
    assert "--reason" in capsys.readouterr().err


def test_generic_unblocks_blocked_technique_posts_to_links(tmp_path, monkeypatch, capsys):
    """The finding-side unblock of a blocked TECHNIQUE: the unblocking finding is
    the link subject, target_kind=blocked_technique, target_ref=<technique_key>.
    target_kind is free text end-to-end, so blocked_technique needs no backend
    change and the technique_key is passed verbatim (never resolved as a slug)."""
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "link", "VA-071",
            "--link-kind", "unblocks",
            "--target-kind", "blocked_technique",
            "--target-ref", "bfla:host:api-example-com",
            "--reason", "org-admin account provisioned; role-grant endpoint now reachable",
        ],
        str(tmp_path),
    )
    link_finding.run(args)
    capsys.readouterr()

    assert fake.puts == []
    endpoint, payload = fake.posts[0]
    assert endpoint == "findings/VA-071/links"
    assert payload["link_kind"] == "unblocks"
    assert payload["target_kind"] == "blocked_technique"
    assert payload["target_ref"] == "bfla:host:api-example-com"
    assert payload["target_id"] is None


def test_generic_link_by_target_id(tmp_path, monkeypatch, capsys):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--link-kind", "related", "--target-kind", "chain", "--target-id", "12"],
        str(tmp_path),
    )
    link_finding.run(args)
    capsys.readouterr()
    endpoint, payload = fake.posts[0]
    assert endpoint == "findings/VA-070/links"
    assert payload["target_kind"] == "chain"
    assert payload["target_id"] == 12
    assert payload["target_ref"] == ""


def test_generic_link_defaults_kind_related_when_only_target_given(tmp_path, monkeypatch, capsys):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--target-kind", "finding", "--target-ref", "VA-071"],
        str(tmp_path),
    )
    link_finding.run(args)
    capsys.readouterr()
    assert fake.posts[0][1]["link_kind"] == "related"


def test_generic_link_requires_target_id_or_ref(tmp_path, monkeypatch, capsys):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["link", "VA-070", "--link-kind", "unblocked_by", "--target-kind", "finding"], str(tmp_path))
    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)
    assert exc.value.code == 1
    assert fake.posts == []
    assert "--target-id" in capsys.readouterr().err


def test_generic_link_rejects_root_cause_kind(tmp_path, monkeypatch, capsys):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--link-kind", "root_cause", "--target-kind", "finding", "--target-ref", "VA-071"],
        str(tmp_path),
    )
    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)
    assert exc.value.code == 1
    assert fake.posts == []
    assert "--root-cause" in capsys.readouterr().err


def test_generic_link_conflicts_with_root_cause_mode(tmp_path, monkeypatch, capsys):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--root-cause", "VA-001", "--target-kind", "finding", "--target-ref", "VA-071"],
        str(tmp_path),
    )
    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)
    assert exc.value.code == 1
    assert fake.posts == [] and fake.puts == []


def test_root_cause_mode_still_uses_put(tmp_path, monkeypatch, capsys):
    """Regression: the existing root-cause mode must keep hitting the PUT route
    and never the generic /links route."""
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(["link", "VA-070", "--root-cause", "VA-001", "--effect", "eliminates_finding"], str(tmp_path))
    link_finding.run(args)
    capsys.readouterr()
    assert fake.posts == []
    endpoint, payload = fake.puts[0]
    assert endpoint == "findings/VA-070/root-cause"
    assert payload["root_cause_slug"] == "VA-001"


def test_root_cause_set_rejects_response_without_link_identity(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    fake.put = lambda _endpoint, _payload: {
        "finding_slug": "VA-070",
        "root_cause_slug": "VA-001",
    }
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--root-cause", "VA-001"],
        str(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)

    assert exc.value.code == 1
    assert "do not retry automatically" in capsys.readouterr().err


def test_root_cause_clear_requires_finding_identity(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    fake.delete = lambda _endpoint: {"cleared": 1}
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--clear-root-cause"],
        str(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)

    assert exc.value.code == 1
    assert "do not retry automatically" in capsys.readouterr().err


def test_intel_link_requires_canonical_finding_envelope(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    fake.patch = lambda _endpoint, _payload: {"message": "accepted"}
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--intel", "12"],
        str(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)

    assert exc.value.code == 1
    assert "do not retry automatically" in capsys.readouterr().err


def test_generic_link_can_be_retargeted_by_id(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "link",
            "VA-070",
            "--link-id",
            "42",
            "--target-kind",
            "finding",
            "--target-ref",
            "VA-072",
            "--reason",
            "Corrected relationship.",
        ],
        str(tmp_path),
    )

    link_finding.run(args)
    capsys.readouterr()

    assert fake.posts == []
    assert fake.patches == [
        (
            "findings/VA-070/links/42",
            {
                "target_kind": "finding",
                "target_ref": "VA-072",
                "notes": "Corrected relationship.",
            },
        )
    ]


def test_generic_link_update_requires_addressed_link_identity(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    fake.patch = lambda _endpoint, _payload: {
        "id": 43,
        "finding_slug": "VA-070",
    }
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--link-id", "42", "--retire"],
        str(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)

    assert exc.value.code == 1
    assert "do not retry automatically" in capsys.readouterr().err


def test_generic_link_rejects_ambiguous_target_selectors(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        [
            "link",
            "VA-070",
            "--target-kind",
            "finding",
            "--target-id",
            "72",
            "--target-ref",
            "VA-072",
        ],
        str(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        link_finding.run(args)

    assert exc.value.code == 1
    assert "only one" in capsys.readouterr().err
    assert fake.posts == []


def test_generic_link_can_be_retired_by_id(
    tmp_path, monkeypatch, capsys
):
    fake = _FakeClient()
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--link-id", "42", "--retire"],
        str(tmp_path),
    )

    link_finding.run(args)
    capsys.readouterr()

    assert fake.patches == [
        ("findings/VA-070/links/42", {"retired": True})
    ]


def test_root_cause_link_prints_each_verdict_effect(tmp_path, monkeypatch, capsys):
    class _EffectClient(_FakeClient):
        def put(self, endpoint: str, payload: dict) -> dict:
            return {**super().put(endpoint, payload), "verification_effect": "keep",
                    "verification_invalidated": False, "changed_axes": ["root_cause_link"]}

    fake = _EffectClient()
    _install(monkeypatch, tmp_path, fake)
    link_finding.run(_parse(
        ["link", "VA-002", "VA-003", "--root-cause", "VA-001",
         "--effect", "eliminates_attack_path"],
        str(tmp_path),
    ))

    err = capsys.readouterr().err
    assert "finding link: VA-002 verdict effect keep (root_cause_link)" in err
    assert "finding link: VA-003 verdict effect keep (root_cause_link)" in err


def test_a_variant_link_prints_the_advisories_its_write_returns(tmp_path, monkeypatch, capsys):
    """A variant_of link that un-accounts reviewed files says so at the keyboard."""
    fake = _FakeClient()
    advisory = {"kind": "finding_anchor_lapsed",
                "detail": "VA-070 is a variant of VA-071, so 1 admitted file(s) ... src/acme.py."}
    fake.post = lambda endpoint, payload: {"id": 9, **payload, "advisories": [advisory]}
    _install(monkeypatch, tmp_path, fake)
    args = _parse(
        ["link", "VA-070", "--link-kind", "variant_of", "--target-kind", "finding",
         "--target-ref", "VA-071"],
        str(tmp_path),
    )

    link_finding.run(args)

    err = capsys.readouterr().err
    assert f"finding link: VA-070: advisory [finding_anchor_lapsed] {advisory['detail']}" in err
