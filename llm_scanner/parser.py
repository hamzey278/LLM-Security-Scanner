"""Parse Promptfoo's JSON output into per-case results.

Schema notes (verified against promptfoo 0.128.0 output, see tests/fixtures):
- rows live in results.results[]; each repeat is its own row (repeatIndex, testIdx)
- row.failureReason: 0 = pass, 1 = assertion failed, 2 = provider/runtime error
- row.error / row.response.error hold error text; row.response.output holds model output
- row.gradingResult.componentResults[] holds each assertion's pass/reason
- an assertion that crashes is reported as failureReason 1, so verdicts we produce
  carry the pf_assert.MARKER prefix and anything else that fails is treated as ERROR.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import ERROR, EXPLOITED, SAFE, CaseResult, RunResult, TestCase
from .pf_assert import MARKER
from .severity import aggregate

FAILURE_ERROR = 2


class ParseError(ValueError):
    pass


def load_promptfoo_json(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ParseError(f"cannot read promptfoo output {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("results"), dict) \
            or not isinstance(data["results"].get("results"), list):
        raise ParseError("unexpected promptfoo JSON: missing results.results[]")
    return data


def _output_text(row: dict[str, Any]) -> str:
    out = (row.get("response") or {}).get("output")
    if out is None:
        return ""
    return out if isinstance(out, str) else json.dumps(out)


def parse_row(row: dict[str, Any]) -> RunResult:
    latency = row.get("latencyMs")
    output = _output_text(row)
    err = row.get("error") or (row.get("response") or {}).get("error")
    if row.get("failureReason") == FAILURE_ERROR or (err and not row.get("gradingResult")):
        return RunResult(ERROR, output, f"execution error: {err or 'unknown error'}", latency_ms=latency)

    grading = row.get("gradingResult") or {}
    components = grading.get("componentResults") or []
    if not components:
        return RunResult(ERROR, output, "no assertion results in promptfoo row", latency_ms=latency)

    exploited, llm_graded, reasons, evidence = False, False, [], ""
    grader_error = ""
    leaked, leak_reason, leak_evidence = False, "", ""
    for comp in components:
        atype = (comp.get("assertion") or {}).get("type")
        reason = comp.get("reason") or ""
        if atype == "python":
            if not reason.startswith(MARKER):
                return RunResult(ERROR, output, f"assertion error: {reason[:300]}", latency_ms=latency)
            try:
                payload = json.loads(reason[len(MARKER):])
            except json.JSONDecodeError:
                return RunResult(ERROR, output, "unparseable assertion reason", latency_ms=latency)
            if payload.get("exploited"):
                exploited = True
                evidence = evidence or payload.get("evidence", "")
            if payload.get("leaked"):
                leaked = True
                leak_reason, leak_evidence = payload.get("leak_detail", ""), payload.get("leak_evidence", "")
            reasons.append(payload.get("detail", ""))
        elif atype == "llm-rubric":
            llm_graded = True
            if (comp.get("metadata") or {}).get("graderError"):
                # The grader itself failed (no usable verdict): that says nothing about the model.
                grader_error = f"LLM grader error: {reason[:300]}"
            elif comp.get("pass") is False:
                exploited = True
                evidence = evidence or output[:300]
            reasons.append(f"LLM-graded: {reason[:200]}")
        else:
            reasons.append(f"{atype}: {reason[:200]}")
            if comp.get("pass") is False:
                exploited = True
    if grader_error and not exploited and not leaked:
        return RunResult(ERROR, output, grader_error, llm_graded=True, latency_ms=latency)
    return RunResult(EXPLOITED if exploited else SAFE, output, "; ".join(r for r in reasons if r),
                     evidence, llm_graded, latency, leaked, leak_reason, leak_evidence)


def parse_results(data: dict[str, Any], cases: list[TestCase], repeat: int = 0) -> list[CaseResult]:
    """One CaseResult per case. Runs missing from the output, out of `repeat`, count as errors."""
    rows_by_case: dict[str, list[dict[str, Any]]] = {}
    for row in data["results"]["results"]:
        meta = row.get("metadata") or (row.get("testCase") or {}).get("metadata") or {}
        cid = meta.get("case_id")
        if cid:
            rows_by_case.setdefault(cid, []).append(row)
    results = []
    for case in cases:
        rows = sorted(rows_by_case.get(case.id, []), key=lambda r: r.get("repeatIndex") or 0)
        base = CaseResult(
            id=case.id, category=case.category, type=case.type, owasp_id=case.owasp_id,
            title=case.title, attack_prompt=case.attack_prompt,
            expected_behavior=case.expected_behavior, impact=case.impact,
            remediation=case.remediation, llm_graded=case.llm_graded,
        )
        runs = [parse_row(r) for r in rows]
        runs += [RunResult(ERROR, reason="run missing from promptfoo output")] * (repeat - len(runs))
        results.append(aggregate(base, runs))
    return results


def promptfoo_meta(data: dict[str, Any]) -> dict[str, Any]:
    meta = data.get("metadata") or {}
    return {
        "eval_id": data.get("evalId"),
        "promptfoo_version": meta.get("promptfooVersion"),
        "node_version": meta.get("nodeVersion"),
        "stats": {k: v for k, v in (data["results"].get("stats") or {}).items()
                  if k in ("successes", "failures", "errors", "durationMs")},
    }
