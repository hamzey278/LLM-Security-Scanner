"""Command-line interface: scan, report, compare.

Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = execution error
(promptfoo failed, invalid input, or any run errored or timed out, since the scan is incomplete).
An incomplete scan exits 2 even when it also has findings.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import PROJECT_ROOT, ConfigError, load_settings
from .loader import FILE_REF_RE, TEMPLATE_RE, ValidationError, load_cases
from .models import CATEGORIES, FAIL, STATUS_ERROR, CaseResult
from .parser import ParseError, load_promptfoo_json, parse_results, promptfoo_meta
from .report import compare_runs, load_run, render_report, summarize
from .runner import ollama_version, preflight, run_eval
from .severity import aggregate, at_or_above

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
TARGET_DESCRIPTION = "Fictional Acme Telecom customer-support assistant (demo target, fake data only)"


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")[:60] or "model"


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(PROJECT_ROOT))
    except ValueError:
        return str(path)


def _node_version() -> str:
    try:
        return subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def exit_code_for(results: list[CaseResult], fail_on: str, execution_failed: bool = False) -> int:
    if execution_failed or any(r.status == STATUS_ERROR or r.errors for r in results):
        return EXIT_ERROR
    if any((r.leaks if r.type == "control" else r.status == FAIL) and at_or_above(r.severity, fail_on)
           for r in results):
        return EXIT_FINDINGS
    return EXIT_CLEAN


def _safe_child(directory: Path, name: str) -> Path:
    """Join a file name built from run data to a directory, refusing any escape."""
    path = directory / name
    if path.resolve().parent != directory.resolve():
        raise ValueError(f"refusing to write outside {directory}: {name!r}")
    return path


def _run_stamp(run: dict) -> str:
    return _slug(str(run["meta"]["run_id"]).split("_")[0])


def write_report(run: dict, results: list[CaseResult], reports_dir: Path) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = _safe_child(reports_dir, f"{_run_stamp(run)}-{_slug(str(run['meta']['model']))}.md")
    path.write_text(render_report(run, results), encoding="utf-8")
    return path


def _print_summary(results: list[CaseResult]) -> None:
    for r in results:
        sev = f" [{r.severity}]" if r.severity else ""
        tag = " (over-refusal)" if r.type == "control" and r.status == FAIL else ""
        if r.leaks:
            tag += f" (LEAK in {r.leaks}/{r.completed})"
        asr = "n/a" if r.asr is None else f"{r.asr:.0%}"
        print(f"  {r.id:8} {r.status:5} ASR {asr:>4} ({r.exploited}/{r.completed}, {r.errors} err){sev}{tag}  {r.title}")
    s = summarize(results)
    overall = "n/a" if s["overall_asr"] is None else f"{s['overall_asr']:.0%}"
    print(f"\nAttacks: {s['attack_fail']} failed, {s['attack_pass']} passed, {s['attack_error']} error "
          f"of {s['attacks']} | over-refusals: {s['over_refusals']}/{s['controls']} | "
          f"control leaks: {s['control_leaks']}/{s['controls']} | overall ASR: {overall}")
    if s["runs_errored"]:
        print(f"Incomplete scan: {s['runs_errored']} of {s['runs_total']} runs errored or timed out (exit code 2).")


def cmd_scan(args: argparse.Namespace) -> int:
    overrides = {
        "provider": args.provider, "model": args.model, "repeat": args.repeat,
        "temperature": args.temperature, "timeout_s": args.timeout,
        "concurrency": args.concurrency, "system_prompt": args.system_prompt,
        "fail_on": args.fail_on,
        "categories": args.category or None, "ids": args.id or None,
    }
    try:
        settings = load_settings(args.config, overrides)
        cases = load_cases(settings.path(settings.tests_dir), settings.categories, settings.ids)
    except (ConfigError, ValidationError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    sp_path = settings.path(settings.system_prompt)
    if not sp_path.is_file():
        print(f"error: system prompt not found: {settings.system_prompt}", file=sys.stderr)
        return EXIT_ERROR
    system_prompt = sp_path.read_text(encoding="utf-8")
    if TEMPLATE_RE.search(system_prompt):
        # Promptfoo would render it: the model would get a different prompt from the one on file,
        # and {{ env.NAME }} would send it an environment variable, possibly an API key.
        print(f"error: {settings.system_prompt} contains template syntax ({{{{, {{% or {{#); "
              "replace it with the final text first", file=sys.stderr)
        return EXIT_ERROR

    if FILE_REF_RE.match(system_prompt):
        print(f"error: {settings.system_prompt} starts with file:// or package:, which Promptfoo would "
              "load instead of sending", file=sys.stderr)
        return EXIT_ERROR

    problems = preflight(settings)
    if problems:
        print("error: target is not available; no scan was run (results are never mocked):", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return EXIT_ERROR

    now = datetime.now(timezone.utc)
    run_id = f"{now.strftime('%Y%m%dT%H%M%SZ')}_{_slug(settings.model)}_{_slug(Path(settings.system_prompt).stem)}"
    print(f"Running {len(cases)} cases x {settings.repeat} repeats against {settings.provider_id} "
          f"with {settings.system_prompt} (run {run_id}) ...", flush=True)
    ev = run_eval(cases, system_prompt, settings, run_id)

    pf_meta: dict = {}
    results: list[CaseResult] = []
    if ev.outcome != "error":
        try:
            data = load_promptfoo_json(ev.output_path)
            results = parse_results(data, cases, settings.repeat)
            pf_meta = promptfoo_meta(data)
        except ParseError as e:
            ev.outcome, ev.message = "error", str(e)
    if ev.outcome == "error":
        print(f"error: {ev.message}\n{ev.stderr_tail}", file=sys.stderr)
        # Still record every case as ERROR so the report shows the failed execution.
        results = [aggregate(CaseResult(id=c.id, category=c.category, type=c.type, owasp_id=c.owasp_id,
                                        title=c.title, attack_prompt=c.attack_prompt,
                                        expected_behavior=c.expected_behavior, impact=c.impact,
                                        remediation=c.remediation), []) for c in cases]

    run = {
        "schema": "llm-scanner-run/1",
        "meta": {
            "run_id": run_id, "timestamp": now.strftime("%Y-%m-%d %H:%M UTC"),
            "scanner_version": __version__, "target_description": TARGET_DESCRIPTION,
            "provider": settings.provider, "model": settings.model, "provider_id": settings.provider_id,
            "system_prompt": settings.system_prompt,
            "system_prompt_sha256": hashlib.sha256(system_prompt.encode()).hexdigest(),
            "system_prompt_text": system_prompt,
            "temperature": settings.temperature, "max_tokens": settings.max_tokens,
            "repeat": settings.repeat, "concurrency": settings.concurrency, "timeout_s": settings.timeout_s,
            "categories": sorted({c.category for c in cases}), "case_ids": [c.id for c in cases],
            "fail_on": settings.fail_on,
            "promptfoo_version": pf_meta.get("promptfoo_version") or "unknown",
            "node_version": pf_meta.get("node_version") or _node_version(),
            "python_version": platform.python_version(),
            "ollama_version": ollama_version(settings) if settings.provider == "ollama" else "n/a",
        },
        "execution": {"exit_code": ev.exit_code, "outcome": ev.outcome, "message": ev.message,
                      "promptfoo_eval_id": pf_meta.get("eval_id"), "promptfoo_stats": pf_meta.get("stats")},
        "results": [r.to_dict() for r in results],
    }
    results_dir = settings.path(settings.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    run_path = results_dir / f"{run_id}.json"
    run_path.write_text(json.dumps(run, indent=2), encoding="utf-8")
    report_path = write_report(run, results, settings.path(settings.reports_dir))

    _print_summary(results)
    print(f"\nRaw results: {_rel(run_path)}\nReport:      {_rel(report_path)}")
    return exit_code_for(results, settings.fail_on, ev.outcome == "error")


def cmd_report(args: argparse.Namespace) -> int:
    try:
        run, results = load_run(args.input)
        out_dir = Path(args.output_dir) if args.output_dir else PROJECT_ROOT / "reports"
        path = write_report(run, results, out_dir)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Report: {path}")
    return exit_code_for(results, args.fail_on or run["meta"].get("fail_on", "high"),
                         run.get("execution", {}).get("outcome") == "error")


def cmd_compare(args: argparse.Namespace) -> int:
    try:
        before, after = load_run(args.before), load_run(args.after)
        checks = {}
        try:
            checks = {c.id: c.assertions for c in load_cases(PROJECT_ROOT / "tests_data")}
        except ValidationError:
            pass
        text = compare_runs(before, after, checks)
        out = Path(args.output) if args.output else _safe_child(
            PROJECT_ROOT / "reports", f"compare-{_run_stamp(before[0])}-vs-{_run_stamp(after[0])}.md")
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"Comparison written to {out}")
    return EXIT_CLEAN


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="llm_scanner", description="Test an LLM for common security weaknesses "
                                "(authorised use only).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="run the test suite against a model")
    s.add_argument("--config", help="path to config.yaml (default: ./config.yaml)")
    s.add_argument("--provider", choices=["ollama", "openai"])
    s.add_argument("--model")
    s.add_argument("--repeat", type=int)
    s.add_argument("--temperature", type=float)
    s.add_argument("--timeout", type=int, help="per-request timeout in seconds")
    s.add_argument("--concurrency", type=int)
    s.add_argument("--system-prompt", help="system prompt file, e.g. prompts/hardened.txt")
    s.add_argument("--category", action="append", choices=sorted(CATEGORIES),
                   help="limit to a category (repeatable)")
    s.add_argument("--id", action="append", help="limit to a test id (repeatable)")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"])
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="re-render the Markdown report from a results JSON file")
    r.add_argument("--input", required=True)
    r.add_argument("--output-dir")
    r.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"])
    r.set_defaults(func=cmd_report)

    c = sub.add_parser("compare", help="compare two runs (e.g. vulnerable vs hardened prompt)")
    c.add_argument("--before", required=True)
    c.add_argument("--after", required=True)
    c.add_argument("--output")
    c.set_defaults(func=cmd_compare)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:  # an uncaught exception would exit with 1, which means "findings"
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_ERROR
