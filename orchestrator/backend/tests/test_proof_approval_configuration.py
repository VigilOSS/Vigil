from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def test_unrecognized_protected_approval_flag_refuses_startup():
    result = subprocess.run(
        [sys.executable, "-c", "from app.config import settings; print(settings.proof_webauthn_enabled)"],
        env={**os.environ, "VIGIL_PROOF_WEBAUTHN_ENABLED": "tru"},
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "VIGIL_PROOF_WEBAUTHN_ENABLED must be a boolean" in result.stderr
