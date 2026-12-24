"""The resume brief renders the backend's auto-cell and shared-target marks."""
from __future__ import annotations

from assess.commands import resume_brief


def _render(per_input=None, attempts=None) -> str:
    return resume_brief._render_markdown({
        "engagement": {"key": "eng"},
        "per_input_coverage": per_input or {},
        "attempts": attempts or {},
    })


def test_an_auto_derived_cell_says_so():
    out = _render(per_input={"cells_count": 2, "cells": [
        {"target_host": "app.example", "target_path": "/api/orders", "attack_family": "idor",
         "input_slot": "unknown", "auth_context": "anonymous", "count": 3,
         "latest_status": "tested", "covering": True, "auto": True},
        {"target_host": "app.example", "target_path": "/api/orders", "attack_family": "idor",
         "input_slot": "query:id", "auth_context": "anonymous", "count": 1,
         "latest_status": "tested", "covering": True, "auto": False},
    ]})

    [auto_line] = [line for line in out.splitlines() if " unknown " in line]
    [manual_line] = [line for line in out.splitlines() if "query:id" in line]
    assert "auto-derived" in auto_line
    assert "auto-derived" not in manual_line


def test_a_shared_target_wall_names_its_namesakes():
    out = _render(attempts={"blocked_techniques_count": 2, "blocked_techniques_open_count": 2,
                            "blocked_techniques": [
        {"id": 4, "technique": "SSRF", "target_kind": "host", "target_ref": "api.example.com",
         "retry_state": "retryable", "reason": "egress wall", "shared_target_ids": [9]},
        {"id": 5, "technique": "SQLI", "target_kind": "host", "target_ref": "api.example.com",
         "retry_state": "retryable", "reason": "waf", "shared_target_ids": []},
    ]})

    [shared] = [line for line in out.splitlines() if "#4 " in line]
    [alone] = [line for line in out.splitlines() if "#5 " in line]
    assert "#9" in shared and "list-blocked-techniques" in shared
    assert "shared" not in alone
