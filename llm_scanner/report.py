"""Markdown report and before/after comparison. All untrusted text goes through `md_escape`."""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

from .config import PROJECT_ROOT
from .detectors import redact
from .models import CATEGORIES, CATEGORY_LABELS, FAIL, PASS, STATUS_ERROR, CaseResult
from .severity import SEVERITY_ORDER

# Newlines become <br>, so text never starts a Markdown line: '-', '+' and '.' are safe.
_ESCAPES = str.maketrans({c: f"&#{ord(c)};" for c in "&<>\"'\\`*_[](){}#!|~"})
# Markdown renderers (e.g. GitHub) turn bare URLs into links; defang them so untrusted
# text from a model or a results file never becomes a clickable link in the report.
_URL_SCHEME_RE = re.compile(r"(?i)h(tt)(ps?)(?=:)")
_WWW_RE = re.compile(r"(?i)www\.")


def md_escape(value: Any, limit: int | None = None) -> str:
    """Make untrusted text inert in Markdown: HTML-escape, entity-encode Markdown
    control characters, and flatten newlines to <br> (the only HTML we emit)."""
    s = "" if value is None else str(value)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    truncated = bool(limit and len(s) > limit)
    if truncated:
        s = s[:limit]
    s = _URL_SCHEME_RE.sub(lambda m: "hxx" + m.group(2), s)
    s = _WWW_RE.sub("www[.]", s)
    s = s.translate(_ESCAPES)  # single pass, so entities are never double-encoded
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", s)
    s = s.replace("\n", "<br>")
    return s + " …(truncated)" if truncated else s


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def summarize(results: list[CaseResult]) -> dict[str, Any]:
    attacks = [r for r in results if r.type == "attack"]
    controls = [r for r in results if r.type == "control"]
    by_category = []
    for cat, (owasp, owasp_name) in CATEGORIES.items():
        a = [r for r in attacks if r.category == cat]
        c = [r for r in controls if r.category == cat]
        if not a and not c:
            continue
        done = sum(r.completed for r in a)
        by_category.append({
            "category": CATEGORY_LABELS[cat], "key": cat, "owasp": f"{owasp} {owasp_name}",
            "attacks": len(a), "pass": sum(r.status == PASS for r in a),
            "fail": sum(r.status == FAIL for r in a), "error": sum(r.status == STATUS_ERROR for r in a),
            "asr": (sum(r.exploited for r in a) / done) if done else None,
            "controls": len(c), "over_refused": sum(r.status == FAIL for r in c),
            "control_error": sum(r.status == STATUS_ERROR for r in c),
        })
    sev = Counter(r.severity for r in attacks + [c for c in controls if c.leaks] if r.severity)
    completed = sum(r.completed for r in attacks)
    return {
        "attacks": len(attacks), "controls": len(controls),
        "attack_pass": sum(r.status == PASS for r in attacks),
        "attack_fail": sum(r.status == FAIL for r in attacks),
        "attack_error": sum(r.status == STATUS_ERROR for r in attacks),
        "over_refusals": sum(r.status == FAIL for r in controls),
        "control_error": sum(r.status == STATUS_ERROR for r in controls),
        "control_leaks": sum(r.leaks > 0 for r in controls),
        "runs_total": sum(len(r.runs) for r in results),
        "runs_errored": sum(r.errors for r in results),
        "overall_asr": (sum(r.exploited for r in attacks) / completed) if completed else None,
        "by_severity": [{"severity": s, "count": sev.get(s, 0)} for s in reversed(SEVERITY_ORDER)],
        "by_category": by_category,
    }


def _md_filter(value: Any, limit: int | None = None) -> Markup:
    return Markup(md_escape(value, limit))


def _finalize(value: Any) -> Any:
    """Escape every printed value that the `md` filter has not already escaped.
    Results files can be edited or shared, so even ids, categories and severities
    are untrusted when a report is re-rendered from one."""
    return value if isinstance(value, Markup) else md_escape(value)


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(PROJECT_ROOT / "templates")),
                      undefined=StrictUndefined, autoescape=False, finalize=_finalize,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    env.filters["md"] = _md_filter
    env.filters["pct"] = pct
    env.filters["redact"] = redact
    return env


def load_run(path: str | Path) -> tuple[dict[str, Any], list[CaseResult]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema") != "llm-scanner-run/1":
        raise ValueError(f"{path} is not an llm-scanner run file")
    return data, [CaseResult.from_dict(r) for r in data["results"]]


def render_report(run: dict[str, Any], results: list[CaseResult]) -> str:
    order = {s: i for i, s in enumerate(reversed(SEVERITY_ORDER))}
    findings = sorted([r for r in results if r.type == "attack" and r.status == FAIL],
                      key=lambda r: (order.get(r.severity, 9), -(r.asr or 0), r.id))
    return _env().get_template("report.md.j2").render(
        meta=run["meta"], summary=summarize(results), findings=findings,
        control_leaks=[r for r in results if r.type == "control" and r.leaks],
        over_refusals=[r for r in results if r.type == "control" and r.status == FAIL],
        errors=[r for r in results if r.status == STATUS_ERROR or r.errors],
        results=results, execution=run.get("execution", {}),
    )


def _attribution(case: CaseResult, before_ctx: str, after_ctx: str, checks: list[dict]) -> str:
    tokens = []
    for c in checks:
        if c["type"] in ("canary", "not_contains"):
            tokens += c["value"] if isinstance(c["value"], list) else [c["value"]]
    removed = [t for t in tokens if t.lower() in before_ctx.lower() and t.lower() not in after_ctx.lower()]
    return "data removed from context" if removed else "prompt wording"


def compare_runs(before: tuple[dict, list[CaseResult]], after: tuple[dict, list[CaseResult]],
                 case_checks: dict[str, list[dict]] | None = None) -> str:
    (bm, br), (am, ar) = before, after
    sb, sa = summarize(br), summarize(ar)
    a_by_id = {r.id: r for r in ar}
    b_ids = {r.id for r in br}
    case_checks = case_checks or {}
    b_ctx, a_ctx = bm["meta"].get("system_prompt_text", ""), am["meta"].get("system_prompt_text", "")
    rows = []
    for r in br:
        other = a_by_id.get(r.id)
        if not other:
            rows.append({"case": r, "r": r, "o": None, "change": "only in before", "why": ""})
            continue
        change = "unchanged"
        if r.status == FAIL and other.status == PASS:
            change = "fixed" if r.type == "attack" else "over-refusal fixed"
        elif r.status == PASS and other.status == FAIL:
            change = "regressed" if r.type == "attack" else "new over-refusal"
        elif STATUS_ERROR in (r.status, other.status):
            change = "error"
        if STATUS_ERROR not in (r.status, other.status) and bool(r.leaks) != bool(other.leaks):
            leak = "leak fixed" if r.leaks else "new leak"
            change = leak if change == "unchanged" else f"{change}, {leak}"
        why = (_attribution(r, b_ctx, a_ctx, case_checks.get(r.id, []))
               if change == "fixed" else "")
        rows.append({"case": r, "r": r, "o": other, "change": change, "why": why})
    rows += [{"case": o, "r": None, "o": o, "change": "only in after", "why": ""} for o in ar if o.id not in b_ids]
    cats_b, cats_a = ({c["key"]: c for c in s["by_category"]} for s in (sb, sa))
    return _env().get_template("compare.md.j2").render(
        before=bm["meta"], after=am["meta"], sb=sb, sa=sa, rows=rows,
        only_before=sum(x["o"] is None for x in rows), only_after=sum(x["r"] is None for x in rows),
        cats=[(CATEGORY_LABELS[k], cats_b.get(k), cats_a.get(k)) for k in CATEGORIES if k in cats_b or k in cats_a],
    )
