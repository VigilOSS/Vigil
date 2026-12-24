"""`agent list` and the resume brief share one no-activity grace period.

``commands/dispatch/agent.py:_NO_ACTIVITY_GRACE_MINUTES`` mirrors
``assessment_memory._NO_ACTIVITY_GRACE_MINUTES``; a drift makes `agent list`
call a dispatch idle that the resume brief does not list, or the reverse.
"""
from __future__ import annotations

from app.services import assessment_memory
from assess.commands.dispatch import agent as dispatch_agent


def test_the_cli_grace_matches_the_resume_brief_grace():
    assert dispatch_agent._NO_ACTIVITY_GRACE_MINUTES == assessment_memory._NO_ACTIVITY_GRACE_MINUTES
