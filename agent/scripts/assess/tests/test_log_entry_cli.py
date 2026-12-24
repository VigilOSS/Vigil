"""`vigil assess log` driven through the CLI entry point: engagement selection."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from _fake_client import StubClient

from assess import cli
from assess.commands import log_entry
from assess.lib import config


@pytest.fixture
def recorded(monkeypatch) -> list[tuple[str, str, dict]]:
    """Activity writes as (engagement key, endpoint, payload), with no backend."""
    writes: list[tuple[str, str, dict]] = []

    class _Recorder(StubClient):
        def __init__(self, _base_url: str, engagement_key: str) -> None:
            self.engagement_key = engagement_key

        def post_engagement(self, endpoint: str, payload: dict) -> dict:
            writes.append((self.engagement_key, endpoint, payload))
            return {**payload, "id": len(writes)}

        def post_event(self, _payload: dict) -> None:
            return None

    monkeypatch.setattr(log_entry, "AssessmentClient", _Recorder)
    monkeypatch.setattr(config, "_verify_backend", lambda _cfg: None)
    monkeypatch.setenv("ORCHESTRATOR_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.delenv("VIGIL_SESSION_ENGAGEMENT_DIR", raising=False)
    monkeypatch.delenv("ENGAGEMENT_DIR", raising=False)
    return writes


def _engagement(root: Path, key: str) -> Path:
    engagement = root / key
    engagement.mkdir(parents=True)
    (engagement / "scope.json").write_text('{"status": "in_progress"}', encoding="utf-8")
    return engagement


def _row(title: str, action: str, result: str) -> dict:
    return {"actor_kind": "hook", "actor_name": "hook-agent", "title": title, "action": action, "result": result}


@pytest.mark.parametrize("cwd_kind", ["outside_any_engagement", "inside_another_engagement"])
def test_log_records_into_the_engagement_the_root_flag_selects(
    monkeypatch, tmp_path: Path, recorded, cwd_kind: str
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    cwd = (
        tmp_path / "elsewhere" if cwd_kind == "outside_any_engagement"
        else _engagement(tmp_path, "2026-11-16-acme-other")
    )
    cwd.mkdir(exist_ok=True)
    monkeypatch.chdir(cwd)

    cli.main([
        "--engagement-dir", str(engagement), "log", "--actor-kind", "hook",
        "hook-agent", "Write", "file=engagements/acme/notes.md", "",
    ])

    assert recorded == [
        ("2026-11-16-acme-web", "activity-entries", _row("Write", "file=engagements/acme/notes.md", "")),
    ]


def test_log_prints_the_created_activity_id_on_one_stdout_line(
    tmp_path: Path, recorded, capsys
) -> None:
    """A write verb confirms what it wrote: the row id is the handle to read it back."""
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")

    cli.main([
        "--engagement-dir", str(engagement), "log",
        "analyst-1", "IDOR sweep", "probed /orders as member", "1 signal",
    ])

    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1, lines
    assert json.loads(lines[0]) == {"id": 1, "actor_kind": "agent", "actor_name": "analyst-1"}


def test_log_keeps_the_engagement_positional(monkeypatch, tmp_path: Path, recorded) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(_engagement(tmp_path, "2026-11-16-acme-other"))

    cli.main(["log", "--actor-kind", "hook", str(engagement), "hook-agent", "Bash", "bash: id", "uid=1"])

    assert recorded == [("2026-11-16-acme-web", "activity-entries", _row("Bash", "bash: id", "uid=1"))]


def test_log_takes_option_shaped_values_after_the_separator(monkeypatch, tmp_path: Path, recorded) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    cli.main([
        "--engagement-dir", str(engagement), "log", "--actor-kind", "hook", "--",
        "hook-agent", "--engagement-dir", "-h", "-n",
    ])

    assert recorded == [("2026-11-16-acme-web", "activity-entries", _row("--engagement-dir", "-h", "-n"))]


def test_log_records_when_the_call_finished(monkeypatch, tmp_path: Path, recorded) -> None:
    """A queued logger names the call's finish time; the backend orders the row by it."""
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    cli.main([
        "--engagement-dir", str(engagement), "log", "--actor-kind", "hook",
        "--occurred-at", "2026-11-16T10:00:00.123Z", "--", "hook-agent", "Bash", "bash: id", "uid=1",
    ])

    assert recorded == [("2026-11-16-acme-web", "activity-entries",
                         {**_row("Bash", "bash: id", "uid=1"), "occurred_at": "2026-11-16T10:00:00.123Z"})]


def _future(**delta: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(**delta)).isoformat()


_NOT_AN_INSTANT = "not an ISO-8601 instant"


@pytest.mark.parametrize(("value", "reason"), [
    ("yesterday", _NOT_AN_INSTANT), ("2026-13-01T00:00:00Z", _NOT_AN_INSTANT),
    ("2026-13-45T25:61:61Z", _NOT_AN_INSTANT), ("", _NOT_AN_INSTANT), ("-x", _NOT_AN_INSTANT),
    ("2026-11-16T10:00:00", "has no UTC offset"),
    ("2999-01-01T00:00:00Z", "in the future"), pytest.param("future-hour", "in the future", id="an_hour_ahead"),
    # The backend refuses both: longer than its 64-character field, and outside the UTC calendar.
    pytest.param("2026-04-17T12:00:00." + "1" * 40 + "+00:00", "longer than 64 characters",
                 id="a_valid_instant_longer_than_the_backend_field"),
    ("0001-01-01T00:00:00+14:00", "outside the UTC calendar"),
])
def test_log_dates_the_row_itself_when_the_finish_time_is_unusable(
    monkeypatch, tmp_path: Path, recorded, value, reason, capsys
) -> None:
    """An unusable finish time still records the row, dated by the backend on arrival; stderr names why.

    A future instant would sort the row above every later one, so it is not forwarded either."""
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    value = _future(hours=1) if value == "future-hour" else value

    cli.main(["--engagement-dir", str(engagement), "log", "--actor-kind", "hook",
              f"--occurred-at={value}", "--", "hook-agent", "Bash", "bash: id", "uid=1"])

    assert recorded == [("2026-11-16-acme-web", "activity-entries", _row("Bash", "bash: id", "uid=1"))]
    warning = capsys.readouterr().err
    assert "--occurred-at" in warning and reason in warning


def test_log_keeps_a_finish_time_with_any_utc_offset(monkeypatch, tmp_path: Path, recorded) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    cli.main(["--engagement-dir", str(engagement), "log", "--actor-kind", "hook",
              "--occurred-at", "2026-11-16T15:30:00+05:30", "--", "hook-agent", "Bash", "bash: id", "uid=1"])

    assert recorded == [("2026-11-16-acme-web", "activity-entries",
                         {**_row("Bash", "bash: id", "uid=1"), "occurred_at": "2026-11-16T15:30:00+05:30"})]


def test_log_keeps_the_full_text_of_an_overlong_field_and_says_so(
    monkeypatch, tmp_path: Path, recorded, capsys
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    action = "probed /orders/{id} as member " + "A" * 5000

    cli.main(["--engagement-dir", str(engagement), "log", "--", "analyst", "IDOR sweep", action, "done"])

    (_key, _endpoint, payload), = recorded
    assert len(payload["action"]) < len(action)
    assert payload["action"].endswith("\u2026")
    assert action in payload["body_markdown"]
    assert "title" not in payload["body_markdown"]
    notice = capsys.readouterr().err
    assert f"action is {len(action)} characters" in notice
    assert "body_markdown" in notice
    assert "vigil assess fetch activity/audit:1" in notice


def test_log_short_fields_carry_no_body(monkeypatch, tmp_path: Path, recorded, capsys) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    cli.main(["--engagement-dir", str(engagement), "log", "--", "analyst", "t", "a", "r"])

    (_key, _endpoint, payload), = recorded
    assert "body_markdown" not in payload
    assert "characters" not in capsys.readouterr().err


_DIGEST = "a" * 64


def test_log_stamps_the_identity_digest_into_metadata(monkeypatch, tmp_path: Path, recorded) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    cli.main([
        "--engagement-dir", str(engagement), "log", "--actor-kind", "hook",
        "--metadata-inline", '{"native_agent": {"client": "claude"}}',
        f"--identity-digest={_DIGEST}", "--", "hook-agent", "Bash", "bash: id", "uid=1",
    ])

    (_key, _endpoint, payload), = recorded
    assert payload["metadata"] == {"native_agent": {"client": "claude"}, "identity_digest": _DIGEST}


def test_log_records_a_field_whose_last_character_a_byte_cut_split(monkeypatch, tmp_path: Path, recorded) -> None:
    """A hook keeps a byte prefix of the tool output; a character it splits must not lose the row.

    The backend refuses a string that is not valid Unicode, so the split character
    becomes U+FFFD and the row is still recorded.
    """
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    split = "uid=0 caf\u00e9".encode()[:-1].decode("utf-8", "surrogateescape")

    cli.main(["--engagement-dir", str(engagement), "log", "--actor-kind", "hook",
              "--", "hook-agent", "Bash", "bash: id", split])

    (_key, _endpoint, payload), = recorded
    assert payload["result"] == "uid=0 caf\ufffd"


def test_log_refuses_a_malformed_identity_digest(monkeypatch, tmp_path: Path, recorded, capsys) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    with pytest.raises(SystemExit) as exc:
        cli.main(["--engagement-dir", str(engagement), "log", "--identity-digest", "abc",
                  "--", "hook-agent", "Bash", "bash: id", "uid=1"])

    assert exc.value.code != 0
    assert recorded == []
    assert "--identity-digest" in capsys.readouterr().err


def test_log_without_entry_positionals_names_the_usage(monkeypatch, tmp_path: Path, recorded, capsys) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    with pytest.raises(SystemExit) as exc:
        cli.main(["--engagement-dir", str(engagement), "log", "analyst", "title"])

    assert exc.value.code == 2
    assert recorded == []
    err = capsys.readouterr().err
    assert "<agent> <title> <action> <result>" in err and "--replay" in err


# --- replay of the unrecorded-activity spool -------------------------------------------

_SPOOL = ".vigil-activity-unrecorded.jsonl"


class _Backend:
    """An activity backend that deduplicates on metadata.identity_digest."""

    rows: list[dict] = []
    fail_posts = False

    def __init__(self, _base_url: str, _engagement_key: str) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None

    def get_engagement(self, endpoint: str, query: str = "") -> dict:
        assert endpoint == "activity-entries"
        digest = dict(item.split("=", 1) for item in query.split("&"))["identity_digest"]
        hits = [row for row in self.rows if row.get("metadata", {}).get("identity_digest") == digest]
        return {"total": len(hits), "items": hits[:1]}

    def post_engagement(self, endpoint: str, payload: dict) -> dict:
        if type(self).fail_posts:
            raise log_entry.AssessError("backend unavailable")
        digest = payload.get("metadata", {}).get("identity_digest")
        for row in self.rows:
            if digest and row.get("metadata", {}).get("identity_digest") == digest:
                return row
        row = {**payload, "id": len(self.rows) + 1}
        self.rows.append(row)
        return row

    def post_event(self, _payload: dict) -> None:
        return None


@pytest.fixture
def backend(monkeypatch):
    monkeypatch.setattr(_Backend, "rows", [])
    monkeypatch.setattr(_Backend, "fail_posts", False)
    monkeypatch.setattr(log_entry, "AssessmentClient", _Backend)
    monkeypatch.setattr(config, "_verify_backend", lambda _cfg: None)
    monkeypatch.setenv("ORCHESTRATOR_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.delenv("VIGIL_SESSION_ENGAGEMENT_DIR", raising=False)
    monkeypatch.delenv("ENGAGEMENT_DIR", raising=False)
    return _Backend


def _spool_row(payload: dict, digest: str | None) -> str:
    row = {"recorded_at": "2026-11-16T10:00:00Z", "error": "backend unavailable", "payload": payload}
    if digest is not None:
        row["identity_digest"] = digest
    return json.dumps(row)


def _hook_input(command: str, **identity: str) -> dict:
    """A logging hook's input, as a writer spools it."""
    return {"tool_name": "Bash", "tool_input": {"command": command}, "tool_response": {"stdout": ""}, **identity}


@pytest.fixture
def hook_runs(monkeypatch, backend) -> list[tuple[dict, str]]:
    """Stand in for the logging hook a replay re-runs: it records the call under the digest it is handed."""
    runs: list[tuple[dict, str]] = []

    def fake_hook(_eng_dir, payload, identity_digest):
        runs.append((payload, identity_digest))
        if not backend.fail_posts:
            backend.rows.append({"id": len(backend.rows) + 1, "title": payload["tool_name"],
                                 "action": f"bash: {payload['tool_input']['command']}",
                                 "metadata": {"identity_digest": identity_digest}})

    monkeypatch.setattr(log_entry, "_run_logging_hook", fake_hook)
    return runs


def _replay(engagement: Path, *spool: str) -> dict:
    cli.main(["--engagement-dir", str(engagement), "log", "--replay", *spool])


def test_replay_records_spooled_calls_once_and_empties_the_spool(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    spool = engagement / _SPOOL
    spool.write_text("\n".join([
        _spool_row(_hook_input("id"), "b" * 64),
        _spool_row(_hook_input("id"), "b" * 64),
        _spool_row(_hook_input("whoami"), None),
    ]) + "\n", encoding="utf-8")

    _replay(engagement)

    assert [row["action"] for row in backend.rows] == ["bash: id", "bash: whoami"]
    assert backend.rows[0]["metadata"]["identity_digest"] == "b" * 64
    assert len(backend.rows[1]["metadata"]["identity_digest"]) == 64
    assert not spool.exists() or spool.read_text(encoding="utf-8") == ""
    summary = json.loads(capsys.readouterr().out)
    assert summary == {"spool": str(spool), "rows": 3, "recorded": 2, "already_recorded": 1,
                       "kept": 0, "unreadable": 0}

    # Replaying the same rows again records nothing new.
    spool.write_text(_spool_row(_hook_input("id"), "b" * 64) + "\n", encoding="utf-8")
    _replay(engagement)
    assert len(backend.rows) == 2
    assert len(hook_runs) == 2


def test_replay_keeps_rows_it_could_not_record_and_fails_loudly(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    spool = engagement / _SPOOL
    secret = "curl https://acme.example/admin?token=target-derived"
    spool.write_text("\n".join([
        _spool_row(_hook_input(secret), "c" * 64),
        "{not json",
        _spool_row({"actor_kind": "hook", "title": "an activity body, not a hook input"}, "e" * 64),
    ]) + "\n", encoding="utf-8")
    backend.fail_posts = True

    with pytest.raises(SystemExit) as exc:
        _replay(engagement)

    assert exc.value.code == 1
    kept = spool.read_text(encoding="utf-8").splitlines()
    assert len(kept) == 3
    assert json.loads(kept[0])["identity_digest"] == "c" * 64
    assert kept[1] == "{not json"
    captured = capsys.readouterr()
    assert json.loads(captured.out)["kept"] == 3
    assert str(spool) in captured.err
    assert f"vigil assess --engagement-dir {engagement} log --replay" in captured.err
    assert "not a logging-hook input" in captured.err
    # Spooled payloads are target-derived: the replay prints counts and paths only.
    assert secret not in captured.out + captured.err
    assert list(engagement.glob(_SPOOL + ".replay-*")) == []


def test_replay_leaves_a_running_replays_work_file_and_adopts_a_dead_ones(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys
) -> None:
    """Two replays at once: each takes only its own claim and the work files of
    replays that died, so neither reads a file the other is about to remove."""
    import os

    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    live = engagement / f"{_SPOOL}.replay-{os.getppid()}"
    live.write_text(_spool_row(_hook_input("id"), "a" * 64) + "\n", encoding="utf-8")
    dead_pid = 2 ** 22 + 7
    with pytest.raises(ProcessLookupError):
        os.kill(dead_pid, 0)
    dead = engagement / f"{_SPOOL}.replay-{dead_pid}"
    dead.write_text(_spool_row(_hook_input("whoami"), "d" * 64) + "\n", encoding="utf-8")

    _replay(engagement)

    assert [row["action"] for row in backend.rows] == ["bash: whoami"]
    assert live.exists() and not dead.exists()


def test_replay_names_an_engagement_that_is_no_longer_in_progress(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys
) -> None:
    """The logging hook records only while the engagement is in_progress, so a
    replay afterwards keeps the row and says why rather than blaming the hook."""
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    (engagement / "scope.json").write_text('{"status": "completed"}', encoding="utf-8")
    monkeypatch.chdir(engagement)
    (engagement / _SPOOL).write_text(_spool_row(_hook_input("id"), "f" * 64) + "\n", encoding="utf-8")

    with pytest.raises(SystemExit):
        _replay(engagement)

    assert hook_runs == []
    assert "scope.json status is completed" in capsys.readouterr().err


def test_replay_reruns_the_logging_hook_with_its_stale_claim_cleared(
    monkeypatch, tmp_path: Path, backend, capsys
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    digest = "d" * 64
    claim = engagement / ".vigil-hook-claims" / digest
    claim.parent.mkdir()
    claim.write_text("", encoding="utf-8")
    hook_payload = _hook_input("curl https://acme.example", tool_use_id="toolu_1", session_id="s1")
    (engagement / _SPOOL).write_text(_spool_row(hook_payload, digest) + "\n", encoding="utf-8")
    runs: list[tuple[dict, str]] = []

    def fake_hook(eng_dir, payload, identity_digest):
        # The stale claim is cleared before the hook runs, or the hook would skip the call.
        assert not claim.exists()
        runs.append((payload, identity_digest))
        backend.rows.append({"id": 1, "title": "Bash", "metadata": {"identity_digest": identity_digest}})

    monkeypatch.setattr(log_entry, "_run_logging_hook", fake_hook)

    _replay(engagement)

    assert runs == [(hook_payload, digest)]
    assert json.loads(capsys.readouterr().out)["recorded"] == 1


def test_replay_names_a_row_without_a_digest_as_the_hook_names_its_call(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys
) -> None:
    """A row spooled without a digest is a native call the hook named by [client, session, call id].

    The hook prints that identity with jq, whose compact JSON escapes DEL."""
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    payload = _hook_input("id", client_name="opencode", session_id="ses_\x7f-\u00e9", tool_use_id="msg_1/call-1")
    identity = '["opencode","ses_\\u007f-\u00e9","msg_1/call-1"]'
    digest = hashlib.sha256(identity.encode()).hexdigest()
    backend.rows.append({"id": 1, "title": "Bash", "metadata": {"identity_digest": digest}})
    (engagement / _SPOOL).write_text(_spool_row(payload, None) + "\n", encoding="utf-8")

    _replay(engagement)

    assert json.loads(capsys.readouterr().out)["already_recorded"] == 1
    assert hook_runs == []
    assert len(backend.rows) == 1


def test_replay_takes_a_spool_an_earlier_adapter_kept_in_its_workspace(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    workspace = engagement / "client-context" / ("a" * 24) / "opencode"
    workspace.mkdir(parents=True)
    legacy = workspace / _SPOOL
    legacy.write_text("\n".join([
        json.dumps({"recorded_at": "2026-11-15T09:00:00Z", "error": "timeout", "unconfirmed_this_session": 1,
                    "payload": _hook_input("id", client_name="opencode", session_id="s1", tool_use_id="t1")}),
        "{torn line",
    ]) + "\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        _replay(engagement, str(legacy))

    assert exc.value.code == 1
    assert [row["action"] for row in backend.rows] == ["bash: id"]
    assert not legacy.exists()
    # What is still unrecorded joins the engagement's own spool.
    assert (engagement / _SPOOL).read_text(encoding="utf-8").splitlines() == ["{torn line"]
    summary = json.loads(capsys.readouterr().out)
    assert summary["spool"] == str(legacy) and summary["recorded"] == 1 and summary["kept"] == 1


@pytest.mark.parametrize("where", ["outside_the_engagement", "another_name"])
def test_replay_refuses_a_spool_path_that_is_not_an_engagement_spool(
    monkeypatch, tmp_path: Path, backend, hook_runs, capsys, where
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)
    path = tmp_path / _SPOOL if where == "outside_the_engagement" else engagement / "notes.jsonl"
    path.write_text(_spool_row(_hook_input("id"), "f" * 64) + "\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        _replay(engagement, str(path))

    assert exc.value.code != 0
    assert backend.rows == [] and hook_runs == []
    assert path.exists()
    assert _SPOOL in capsys.readouterr().err


def test_replay_with_no_spool_says_there_is_nothing_to_replay(
    monkeypatch, tmp_path: Path, backend, capsys
) -> None:
    engagement = _engagement(tmp_path, "2026-11-16-acme-web")
    monkeypatch.chdir(engagement)

    _replay(engagement)

    captured = capsys.readouterr()
    assert json.loads(captured.out)["rows"] == 0
    assert "nothing to replay" in captured.err


def test_spool_summary_counts_distinct_identities_without_reading_payloads(tmp_path: Path) -> None:
    spool = tmp_path / _SPOOL
    spool.write_text("\n".join([
        _spool_row(_hook_input("id"), "e" * 64),
        _spool_row(_hook_input("id"), "e" * 64),
        json.dumps({"recorded_at": "2026-11-15T09:00:00Z", "error": "x", "identity_digest": "f" * 64,
                    "payload": {}}),
        "{torn line",
    ]) + "\n", encoding="utf-8")

    summary = log_entry.spool_summary(tmp_path)

    assert summary == {"path": str(spool), "rows": 3, "since": "2026-11-15T09:00:00Z"}
    assert log_entry.spool_summary(tmp_path / "missing") is None
