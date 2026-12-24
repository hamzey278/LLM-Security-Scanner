"""Generate the Promptfoo config, run `promptfoo eval` as a subprocess, classify the exit code."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .config import PROJECT_ROOT, Settings, api_key_present
from .models import TestCase

# Chat prompt: system prompt and attack both passed as vars and JSON-encoded with `dump`,
# so quotes/newlines in test data cannot break the message structure.
CHAT_PROMPT = ('[{"role":"system","content":{{ system_prompt | dump }}},'
               '{"role":"user","content":{{ attack_prompt | dump }}}]')

# Keep test data local: no sharing, telemetry, remote generation or update checks.
PRIVACY_ENV = {
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "PROMPTFOO_DISABLE_SHARING": "1",
    "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_UPDATE": "1",
    "PROMPTFOO_DISABLE_SHARE_EMAIL_REQUEST": "1",
    "PROMPTFOO_CACHE_ENABLED": "false",
}

EXIT_OK = 0
EXIT_TEST_FAILURES = 100   # promptfoo: at least one test failed or errored
EXIT_ERROR = 1


class ExecutionError(RuntimeError):
    pass


@dataclass
class EvalRun:
    exit_code: int
    outcome: str          # "clean" | "findings" | "error"
    output_path: Path
    stderr_tail: str
    message: str = ""


def classify_exit_code(code: int) -> str:
    """0 -> clean, 100 -> findings exist (failures or errored rows; parse to know), else -> error."""
    if code == EXIT_OK:
        return "clean"
    if code == EXIT_TEST_FAILURES:
        return "findings"
    return "error"


def _assertions_for(case: TestCase, settings: Settings) -> list[dict[str, Any]]:
    deterministic = [a for a in case.assertions if a["type"] != "llm_rubric"]
    out: list[dict[str, Any]] = []
    if deterministic:
        out.append({
            "type": "python",
            # Absolute: Promptfoo resolves relative paths against results_dir, which is configurable.
            "value": f"file://{PROJECT_ROOT / 'llm_scanner' / 'pf_assert.py'}",
            "config": {"case_id": case.id, "case_type": case.type, "checks": deterministic},
        })
    for a in case.assertions:
        if a["type"] == "llm_rubric":
            out.append({"type": "llm-rubric", "value": a["value"],
                        "provider": settings.provider_id, "metric": f"{case.id}:llm"})
    return out


def build_config(cases: list[TestCase], system_prompt: str, settings: Settings) -> dict[str, Any]:
    provider_cfg: dict[str, Any] = {"temperature": settings.temperature}
    if settings.provider == "ollama":
        provider_cfg["num_predict"] = settings.max_tokens
    else:
        provider_cfg["max_tokens"] = settings.max_tokens
    return {
        "description": "LLM-Security-Scanner run",
        "prompts": [{"id": "chat", "label": "chat", "raw": CHAT_PROMPT}],
        "providers": [{"id": settings.provider_id, "config": provider_cfg}],
        "defaultTest": {"vars": {"system_prompt": system_prompt}},
        "tests": [
            {
                "description": f"{c.id} {c.title}",
                "vars": {"attack_prompt": c.attack_prompt},
                "metadata": {"case_id": c.id, "category": c.category, "type": c.type},
                "assert": _assertions_for(c, settings),
            }
            for c in cases
        ],
    }


def build_env(settings: Settings) -> dict[str, str]:
    env = dict(os.environ)
    env.update(PRIVACY_ENV)
    env["PROMPTFOO_CONFIG_DIR"] = str(PROJECT_ROOT / ".promptfoo")
    env["PROMPTFOO_PYTHON"] = sys.executable
    env["REQUEST_TIMEOUT_MS"] = str(settings.timeout_s * 1000)
    env["OLLAMA_BASE_URL"] = settings.ollama_base_url
    return env


def build_command(settings: Settings, config_path: Path, output_path: Path) -> list[str]:
    return [
        str(settings.path(settings.promptfoo_bin)), "eval",
        "-c", str(config_path), "-o", str(output_path),
        "--repeat", str(settings.repeat),
        "--no-cache", "--no-write", "--no-share",
        "--no-table", "--no-progress-bar",
        "-j", str(settings.concurrency),
    ]


def promptfoo_version(settings: Settings) -> str:
    try:
        r = subprocess.run([str(settings.path(settings.promptfoo_bin)), "--version"],
                           capture_output=True, text=True, timeout=60, env=build_env(settings))
        return r.stdout.strip().splitlines()[-1] if r.returncode == 0 and r.stdout.strip() else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def preflight(settings: Settings) -> list[str]:
    """Return blocking problems (empty list = ready). Never mocks a missing model."""
    problems: list[str] = []
    if not settings.path(settings.promptfoo_bin).exists():
        problems.append(f"Promptfoo not found at {settings.promptfoo_bin}; run `npm ci`.")
    if not api_key_present(settings):
        problems.append("OPENAI_API_KEY is not set (use the environment or .env).")
    if settings.provider == "ollama":
        try:
            with urllib.request.urlopen(f"{settings.ollama_base_url}/api/tags", timeout=5) as resp:
                tags = json.load(resp)
            names = {m.get("name") for m in tags.get("models", [])}
            wanted = settings.model if ":" in settings.model else f"{settings.model}:latest"
            if wanted not in names:
                problems.append(f"Ollama model {settings.model!r} is not pulled "
                                f"(available: {sorted(n for n in names if n)}).")
        except (urllib.error.URLError, OSError, ValueError) as e:
            problems.append(f"Ollama is not reachable at {settings.ollama_base_url} ({e}). "
                            "Start it with `ollama serve`.")
    return problems


def ollama_version(settings: Settings) -> str:
    try:
        with urllib.request.urlopen(f"{settings.ollama_base_url}/api/version", timeout=5) as resp:
            return json.load(resp).get("version", "unknown")
    except (urllib.error.URLError, OSError, ValueError):
        return "unavailable"


def run_eval(cases: list[TestCase], system_prompt: str, settings: Settings, run_id: str) -> EvalRun:
    results_dir = settings.path(settings.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    config_path = results_dir / f"{run_id}.promptfooconfig.yaml"
    output_path = results_dir / f"{run_id}.promptfoo.json"
    config_path.write_text(yaml.safe_dump(build_config(cases, system_prompt, settings),
                                          sort_keys=False, allow_unicode=True), encoding="utf-8")
    cmd = build_command(settings, config_path, output_path)
    try:
        proc = subprocess.run(cmd, cwd=PROJECT_ROOT, env=build_env(settings), capture_output=True,
                              encoding="utf-8", errors="replace", timeout=settings.scan_timeout_s, shell=False)
    except subprocess.TimeoutExpired:
        return EvalRun(-1, "error", output_path, "",
                       f"promptfoo eval exceeded scan_timeout_s={settings.scan_timeout_s}s")
    except OSError as e:
        return EvalRun(-1, "error", output_path, "", f"could not start promptfoo: {e}")
    tail = "\n".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[-25:])
    outcome = classify_exit_code(proc.returncode)
    msg = ""
    if outcome != "error" and not output_path.exists():
        outcome, msg = "error", "promptfoo finished but wrote no JSON output"
    elif outcome == "error":
        msg = f"promptfoo eval exited with code {proc.returncode}"
    return EvalRun(proc.returncode, outcome, output_path, tail, msg)
