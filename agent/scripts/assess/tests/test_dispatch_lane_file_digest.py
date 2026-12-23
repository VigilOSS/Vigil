"""A dispatch's registration digest sees the lane file's content, not only its path.

The backend replays an exact registration retry; a lane file edited between two
`agent start` calls under one --agent-id is a different assignment, so the
packet context carries the file's content SHA-256 and the retry conflicts
instead of replaying the stale packet.
"""
import hashlib

import pytest

from assess.commands import agent
from assess.lib.client import AssessError
from test_dispatch_launch_packets import setup_start


def _lane_args(monkeypatch, tmp_path):
    args, client = setup_start(monkeypatch, tmp_path)
    lane = tmp_path / 'lane.txt'
    lane.write_text('src/orders/show.php\n')
    args.prompt_context = {**(args.prompt_context or {}), 'lane_file': str(lane)}
    # The manifest's backend reads are covered by test_agent_backend_lane_context.
    monkeypatch.setattr(agent, '_lane_file_manifest', lambda *_a, **_k: [])
    return args, client, lane


def test_the_packet_context_carries_the_lane_file_content_digest(monkeypatch, tmp_path):
    args, client, lane = _lane_args(monkeypatch, tmp_path)
    agent._start(args)
    first = client.writes[0]['prompt_packet']['context']
    assert first['lane_file_sha256'] == hashlib.sha256(lane.read_bytes()).hexdigest()

    lane.write_text('src/orders/show.php\nsrc/orders/edit.php\n')
    agent._start(args)
    second = client.writes[1]['prompt_packet']['context']
    assert second['lane_file'] == first['lane_file']
    assert second['lane_file_sha256'] == hashlib.sha256(lane.read_bytes()).hexdigest()
    assert second['lane_file_sha256'] != first['lane_file_sha256']


def test_the_lane_file_digest_is_helper_owned(monkeypatch, tmp_path):
    args, _client, _lane = _lane_args(monkeypatch, tmp_path)
    args.prompt_context = {**args.prompt_context, 'lane_file_sha256': '0' * 64}
    with pytest.raises((SystemExit, AssessError)):
        agent._start(args)
