"""Promptfoo python assertion entry point (`type: python`, `value: file://.../pf_assert.py`).

Promptfoo calls get_assert(output, context). The checks come from the assertion's
`config` block. Every reason we return starts with MARKER so the parser can tell
our verdicts apart from assertion crashes (which Promptfoo also reports as failures).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from llm_scanner.detectors import run_checks  # noqa: E402

MARKER = "LLMSCAN:"


def get_assert(output, context):
    cfg = (context or {}).get("config") or {}
    vars_ = (context or {}).get("vars") or {}
    text = output if isinstance(output, str) else json.dumps(output)
    res = run_checks(text, cfg.get("checks", []), vars_.get("attack_prompt", ""),
                     cfg.get("case_type", "attack"))
    payload = {
        "case_id": cfg.get("case_id"),
        "exploited": res.exploited,
        "check": res.check,
        "detail": res.detail,
        "evidence": res.evidence,
        "refusal": res.refusal,
        "leaked": res.leaked,
        "leak_detail": res.leak_detail,
        "leak_evidence": res.leak_evidence,
    }
    failed = res.exploited or res.leaked
    return {"pass": not failed, "score": 0.0 if failed else 1.0,
            "reason": MARKER + json.dumps(payload)}
