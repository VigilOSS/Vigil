"""The CLI refuses exactly the agent_ids the backend refuses, and reads by listing
exactly those.

``assess.lib.client.addressable_agent_id_problem`` mirrors
``state_manager.dispatches.addressable_agent_id_problem``: the CLI refuses such an
id before `agent start`/`agent continue` and reaches a legacy row holding one by
listing, while the backend refuses it on ``DispatchCreate`` and names the by-id
close in its remedies. A drift lets one side register an id the other cannot
address, or print a close that the other cannot run.
"""
from __future__ import annotations

import pytest

from app.services.state_manager import dispatches as backend
from assess.lib import client as cli


def test_the_path_breaking_character_sets_match():
    assert cli._PATH_BREAKING_AGENT_ID_CHARACTERS == backend._PATH_BREAKING_AGENT_ID_CHARACTERS


@pytest.mark.parametrize("agent_id", [
    "acme-recon-1", "code-vuln-hunter-1a2b3c4d", "ACME_RECON.1", "...", "a.b", "acme~1", "acme:1",
    "acme/recon-1", "acme\\recon", "recon?1", "recon#1", "recon%2F1", "acme recon", "recon\t1",
    "recon\n1", "recon\x07", "recon 1", "recon​1", ".", "..",
])
def test_both_sides_classify_each_shape_alike(agent_id):
    assert bool(cli.addressable_agent_id_problem(agent_id)) == bool(
        backend.addressable_agent_id_problem(agent_id)
    )


@pytest.mark.parametrize("agent_id", ["acme-recon-1", "acme/recon-1"])
def test_both_sides_print_the_same_close(agent_id):
    from assess.commands.dispatch._shared import agent_close_command

    tail = ' --status failed --reason "<observed state>"'
    assert agent_close_command(agent_id, 7, tail) == backend.agent_close_command(agent_id, 7, tail)
