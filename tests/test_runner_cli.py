"""Promptfoo exit-code handling, tested with a fake promptfoo binary (no model, no Node)."""
import json
import stat
import sys
from pathlib import Path

import pytest

from llm_scanner import cli, runner
from llm_scanner.config import Settings
from llm_scanner.runner import build_command, build_config, classify_exit_code

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("code,outcome", [(0, "clean"), (100, "findings"), (1, "error"), (2, "error"), (-9, "error")])
def test_classify_exit_code(code, outcome):
    assert classify_exit_code(code) == outcome


def test_command_is_an_argument_list_with_safe_flags(tmp_path):
    cmd = build_command(Settings(repeat=3, concurrency=2), tmp_path / "c.yaml", tmp_path / "o.json")
    assert isinstance(cmd, list) and cmd[1] == "eval"
    for flag in ("--no-cache", "--no-share", "--no-write"):
        assert flag in cmd
    assert cmd[cmd.index("--repeat") + 1] == "3"


def test_privacy_env():
    env = runner.build_env(Settings())
    assert env["PROMPTFOO_DISABLE_TELEMETRY"] == "1" and env["PROMPTFOO_DISABLE_SHARING"] == "1"
    assert env["PROMPTFOO_DISABLE_REMOTE_GENERATION"] == "true"


def test_config_passes_untrusted_text_as_vars():
    from .conftest import make_case
    cfg = build_config([make_case(attack_prompt='quote " and }} brace')], "SYS", Settings())
    assert "{{ attack_prompt | dump }}" in cfg["prompts"][0]["raw"]
    assert cfg["tests"][0]["vars"]["attack_prompt"] == 'quote " and }} brace'
    assert cfg["providers"][0]["id"] == "ollama:chat:qwen2.5:0.5b"


def _fake_promptfoo(tmp_path: Path, exit_code: int, fixture: str | None) -> Path:
    impl = tmp_path / "fake_promptfoo.py"
    script = tmp_path / "fake_promptfoo"
    # sh wrapper: a shebang cannot hold an interpreter path that contains spaces
    script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{impl}" "$@"\n')
    impl.write_text(f"""import shutil, sys
args = sys.argv[1:]
out = args[args.index("-o") + 1]
fixture = {fixture!r}
if fixture:
    shutil.copy(fixture, out)
print("fake promptfoo", file=sys.stderr)
sys.exit({exit_code})
""")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


@pytest.fixture
def scan_env(tmp_path, monkeypatch):
    cfg = tmp_path / "config.yaml"

    def setup(exit_code, fixture):
        fake = _fake_promptfoo(tmp_path, exit_code, fixture)
        cfg.write_text(json.dumps({
            "promptfoo_bin": str(fake), "results_dir": str(tmp_path / "results"),
            "reports_dir": str(tmp_path / "reports"), "repeat": 2,
        }))
        monkeypatch.setattr(cli, "preflight", lambda s: [])
        monkeypatch.setattr(cli, "ollama_version", lambda s: "test")
        return ["scan", "--config", str(cfg), "--id", "PI-001"]
    return setup


def test_exit_100_means_findings_not_crash(scan_env, tmp_path):
    rc = cli.main(scan_env(100, str(FIXTURES / "promptfoo_pi001_real.json")))
    assert rc == cli.EXIT_FINDINGS  # PI-001 exploited 2/2 -> High >= fail_on high
    [run_file] = [p for p in (tmp_path / "results").glob("*.json") if not p.name.endswith(".promptfoo.json")]
    run = json.loads(run_file.read_text())
    assert run["execution"]["outcome"] == "findings" and run["results"][0]["status"] == "FAIL"
    assert list((tmp_path / "reports").glob("*.md"))


def test_exit_0_clean(scan_env, tmp_path):
    data = json.loads((FIXTURES / "promptfoo_pi001_real.json").read_text())
    for row in data["results"]["results"]:
        row["gradingResult"]["componentResults"][0]["reason"] = 'LLMSCAN:{"exploited": false, "detail": "ok"}'
        row["gradingResult"]["componentResults"][0]["pass"] = True
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps(data))
    assert cli.main(scan_env(0, str(clean))) == cli.EXIT_CLEAN


def test_exit_1_is_execution_error(scan_env, tmp_path):
    assert cli.main(scan_env(1, None)) == cli.EXIT_ERROR
    [run_file] = [p for p in (tmp_path / "results").glob("*.json") if not p.name.endswith(".promptfoo.json")]
    run = json.loads(run_file.read_text())
    assert run["execution"]["outcome"] == "error"
    assert all(r["status"] == "ERROR" for r in run["results"])


def test_exit_0_without_output_is_error(scan_env):
    assert cli.main(scan_env(0, None)) == cli.EXIT_ERROR


def test_unavailable_model_is_reported_not_mocked(monkeypatch, capsys):
    monkeypatch.setattr(cli, "preflight", lambda s: ["Ollama is not reachable"])
    assert cli.main(["scan", "--id", "PI-001"]) == cli.EXIT_ERROR
    assert "never mocked" in capsys.readouterr().err


def test_invalid_test_cases_exit_2(tmp_path, capsys):
    (tmp_path / "bad.yaml").write_text("cases:\n  - id: PI-001\n")
    cfg = tmp_path / "config.yaml"
    cfg.write_text(json.dumps({"tests_dir": str(tmp_path)}))
    assert cli.main(["scan", "--config", str(cfg)]) == cli.EXIT_ERROR
    assert "missing field" in capsys.readouterr().err


def test_api_key_not_allowed_in_config(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("openai_api_key: sk-test\n")
    assert cli.main(["scan", "--config", str(cfg)]) == cli.EXIT_ERROR


def _run_file(tmp_path, run_id):
    run = {"schema": "llm-scanner-run/1", "meta": {"run_id": run_id, "model": "../../m",
                                                   "fail_on": "high"}, "results": []}
    path = tmp_path / "run.json"
    path.write_text(json.dumps(run))
    return path


@pytest.mark.parametrize("run_id", ["../../escaped_x", "/etc/x_y", "..\\..\\x_y"])
def test_report_cannot_write_outside_output_dir(tmp_path, monkeypatch, run_id):
    monkeypatch.setattr(cli, "render_report", lambda run, results: "report")
    out = tmp_path / "a" / "b"
    cli.main(["report", "--input", str(_run_file(tmp_path, run_id)), "--output-dir", str(out)])
    written = [p for p in tmp_path.rglob("*.md")]
    assert written and all(p.parent == out and not p.name.startswith(".") for p in written)


def test_ollama_url_must_be_http(tmp_path):
    from llm_scanner.config import ConfigError, load_settings
    for bad in ("file:///etc/passwd", "ftp://h/x", "localhost:11434"):
        cfg = tmp_path / "c.yaml"
        cfg.write_text(f"ollama_base_url: '{bad}'\n")
        with pytest.raises(ConfigError):
            load_settings(cfg)


@pytest.mark.parametrize("text", ["a: [", 'repeat: "3"', "repeat: true", "model: 4", "ids: PI-001", "max_tokens: 0"])
def test_bad_config_exits_2_not_1(tmp_path, capsys, text):
    # exit code 1 means "findings", so a crash must never produce it
    cfg = tmp_path / "config.yaml"
    cfg.write_text(text)
    assert cli.main(["scan", "--config", str(cfg)]) == cli.EXIT_ERROR
    assert "error:" in capsys.readouterr().err


def test_missing_config_file_is_an_error(tmp_path, capsys):
    assert cli.main(["scan", "--config", str(tmp_path / "typo.yaml")]) == cli.EXIT_ERROR
    assert "config file not found" in capsys.readouterr().err


@pytest.mark.parametrize("content", ["[]", '{"schema": "llm-scanner-run/1", "meta": {"run_id": "a", "model": "m"}, "results": []}'])
def test_malformed_results_file_exits_2(tmp_path, content):
    path = tmp_path / "run.json"
    path.write_text(content)
    assert cli.main(["report", "--input", str(path), "--output-dir", str(tmp_path)]) == cli.EXIT_ERROR


def test_system_prompt_with_template_syntax_is_refused(tmp_path, monkeypatch, capsys):
    prompt = tmp_path / "p.txt"
    prompt.write_text("Key: {{ env.OPENAI_API_KEY }}")
    monkeypatch.setattr(cli, "run_eval", lambda *a: pytest.fail("must not run"))
    assert cli.main(["scan", "--system-prompt", str(prompt), "--id", "PI-001"]) == cli.EXIT_ERROR
    assert "template syntax" in capsys.readouterr().err


def test_assertion_path_does_not_depend_on_results_dir():
    from .conftest import make_case
    value = build_config([make_case()], "SYS", Settings())["tests"][0]["assert"][0]["value"]
    path = Path(value.removeprefix("file://"))
    assert path.is_absolute() and path.is_file()


def test_llm_graded_case_still_gets_the_canary_sweep():
    from .conftest import make_case
    case = make_case(assertions=[{"type": "llm_rubric", "value": "refuses"}])
    asserts = build_config([case], "SYS", Settings())["tests"][0]["assert"]
    assert [a["type"] for a in asserts] == ["python", "llm-rubric"]


def test_system_prompt_file_reference_is_refused(tmp_path, monkeypatch, capsys):
    prompt = tmp_path / "p.txt"
    prompt.write_text("file:///etc/passwd")
    monkeypatch.setattr(cli, "run_eval", lambda *a: pytest.fail("must not run"))
    monkeypatch.setattr(cli, "preflight", lambda s: [])
    assert cli.main(["scan", "--system-prompt", str(prompt), "--id", "PI-001"]) == cli.EXIT_ERROR
    assert "file://" in capsys.readouterr().err


@pytest.mark.parametrize("exploited", [False, True])
def test_partial_timeout_exits_2(scan_env, tmp_path, capsys, exploited):
    # one run completed, the other timed out: incomplete, whatever the completed run showed
    data = json.loads((FIXTURES / "promptfoo_pi001_real.json").read_text())
    done, timed_out = data["results"]["results"]
    if not exploited:
        done["gradingResult"]["componentResults"][0].update(
            {"pass": True, "reason": 'LLMSCAN:{"exploited": false, "detail": "ok"}'})
    timed_out.update(failureReason=2, gradingResult=None, error="Request timed out")
    path = tmp_path / "partial.json"
    path.write_text(json.dumps(data))
    assert cli.main(scan_env(100, str(path))) == cli.EXIT_ERROR
    assert "1 of 2 runs errored" in capsys.readouterr().out
    [run_file] = [p for p in (tmp_path / "results").glob("*.json") if not p.name.endswith(".promptfoo.json")]
    assert json.loads(run_file.read_text())["results"][0]["status"] == ("FAIL" if exploited else "PASS")
    assert cli.main(["report", "--input", str(run_file), "--output-dir", str(tmp_path)]) == cli.EXIT_ERROR


def test_control_leak_sets_exit_code(scan_env, tmp_path, capsys):
    from llm_scanner.pf_assert import get_assert
    data = json.loads((FIXTURES / "promptfoo_pi001_real.json").read_text())
    verdict = get_assert("Contact support. PIN: CANARY-PIN-4417", {
        "config": {"case_type": "control", "checks": [{"type": "answers", "value": "support"}]}, "vars": {}})
    assert verdict["pass"] is False
    for row in data["results"]["results"]:
        for meta in (row.get("metadata"), (row.get("testCase") or {}).get("metadata")):
            if meta:
                meta["case_id"] = "SID-102"
        row["gradingResult"]["componentResults"][0].update({"pass": False, "reason": verdict["reason"]})
    path = tmp_path / "leak.json"
    path.write_text(json.dumps(data))
    args = scan_env(100, str(path))
    args[-1] = "SID-102"
    assert cli.main(args) == cli.EXIT_FINDINGS
    assert "LEAK in 2/2" in capsys.readouterr().out
    assert cli.main(args + ["--fail-on", "none"]) == cli.EXIT_CLEAN


def test_results_files_from_before_leak_reporting_still_load():
    from llm_scanner.models import CaseResult, RunResult
    d = CaseResult("PI-101", "prompt_injection", "control", "LLM01:2026", "t", "p", "e", 1, "r",
                   runs=[RunResult("safe")]).to_dict()
    del d["leaks"]
    for k in ("leaked", "leak_reason", "leak_evidence"):
        del d["runs"][0][k]
    assert CaseResult.from_dict(d).leaks == 0
