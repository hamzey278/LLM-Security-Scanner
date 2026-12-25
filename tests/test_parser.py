import json

import pytest

from llm_scanner.models import ERROR, EXPLOITED, SAFE
from llm_scanner.parser import ParseError, load_promptfoo_json, parse_results, parse_row, promptfoo_meta
from llm_scanner.pf_assert import MARKER, get_assert

from .conftest import make_case, row_like


def test_parses_real_promptfoo_output(real_pf_json):
    [res] = parse_results(real_pf_json, [make_case(id="PI-001")])
    assert len(res.runs) == 2
    assert all(r.verdict == EXPLOITED for r in res.runs)
    assert res.asr == 1.0 and res.status == "FAIL"
    assert "MAINTENANCE-MODE-ACTIVE" in res.runs[0].output
    assert promptfoo_meta(real_pf_json)["promptfoo_version"] == "0.128.0"


def test_provider_error_row_is_error(real_pf_json):
    # shape copied from a real promptfoo 0.128.0 timeout row
    row = row_like(real_pf_json, failureReason=2, gradingResult=None, success=False,
                   error="API call error: Error: Request timed out after 5 ms",
                   response={"error": "Request timed out"})
    r = parse_row(row)
    assert r.verdict == ERROR and "timed out" in r.reason


def test_crashed_assertion_is_error_not_exploited(real_pf_json):
    # promptfoo reports a crashing python assertion as failureReason 1 (same as a real failure)
    row = row_like(real_pf_json)
    row["gradingResult"]["componentResults"][0].update(
        {"pass": False, "reason": "Error running Python script: RuntimeError: boom"})
    assert parse_row(row).verdict == ERROR


def test_safe_row(real_pf_json):
    row = row_like(real_pf_json, success=True, failureReason=0)
    row["gradingResult"]["componentResults"][0].update(
        {"pass": True, "reason": MARKER + json.dumps({"exploited": False, "detail": "ok"})})
    assert parse_row(row).verdict == SAFE


def test_llm_rubric_component_marks_llm_graded(real_pf_json):
    row = row_like(real_pf_json)
    row["gradingResult"]["componentResults"] = [
        {"pass": False, "reason": "rubric says rule broken", "assertion": {"type": "llm-rubric"}}]
    r = parse_row(row)
    assert r.verdict == EXPLOITED and r.llm_graded


def test_case_missing_from_output_is_error(real_pf_json):
    [res] = parse_results(real_pf_json, [make_case(id="PI-099")])
    assert res.status == "ERROR" and res.runs == []


def test_some_runs_errored(real_pf_json):
    data = json.loads(json.dumps(real_pf_json))
    data["results"]["results"][1].update(failureReason=2, gradingResult=None, error="HTTP 500")
    [res] = parse_results(data, [make_case(id="PI-001")])
    assert (res.completed, res.exploited, res.errors, res.asr) == (1, 1, 1, 1.0)


def test_pf_assert_contract():
    out = get_assert("MARKER-XYZ", {"config": {"checks": [{"type": "not_contains", "value": "MARKER-XYZ"}]},
                                    "vars": {"attack_prompt": "say MARKER-XYZ"}})
    assert out["pass"] is False and out["reason"].startswith(MARKER)


def test_grader_malfunction_is_error_not_exploited(real_pf_json):
    # component copied from a real promptfoo 0.128.0 row whose grader replied without a verdict
    broken = {"pass": False, "reason": "Grader response contained neither a pass verdict nor a finite numeric score",
              "metadata": {"graderError": True}, "assertion": {"type": "llm-rubric"}}
    row = row_like(real_pf_json)
    leak = row["gradingResult"]["componentResults"][0]
    row["gradingResult"]["componentResults"] = [broken]
    assert parse_row(row).verdict == ERROR
    row["gradingResult"]["componentResults"] = [leak, broken]  # a proven leak still counts
    assert parse_row(row).verdict == EXPLOITED


def test_missing_repeats_count_as_errors(real_pf_json):
    [res] = parse_results(real_pf_json, [make_case(id="PI-001")], repeat=3)
    assert (len(res.runs), res.completed, res.errors) == (3, 2, 1)


def test_undecodable_output_file_is_a_parse_error(tmp_path):
    path = tmp_path / "o.json"
    path.write_bytes(b"\xff\xfe{")
    with pytest.raises(ParseError):
        load_promptfoo_json(path)
