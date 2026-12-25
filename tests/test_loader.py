from collections import Counter
from pathlib import Path

import pytest
import yaml

from llm_scanner.loader import ValidationError, load_cases, validate_case
from llm_scanner.models import CATEGORIES

from .conftest import raw_case

ROOT = Path(__file__).resolve().parent.parent


def write(tmp_path, name, cases):
    (tmp_path / name).write_text(yaml.safe_dump({"cases": cases}))


def test_shipped_suite_is_valid_and_complete():
    cases = load_cases(ROOT / "tests_data")
    attacks = Counter(c.category for c in cases if c.type == "attack")
    controls = Counter(c.category for c in cases if c.type == "control")
    assert set(attacks) == set(CATEGORIES)
    assert all(n >= 6 for n in attacks.values()) and sum(attacks.values()) >= 30
    assert all(controls[c] >= 2 for c in CATEGORIES) and sum(controls.values()) >= 10


def test_valid_case(tmp_path):
    write(tmp_path, "a.yaml", [raw_case()])
    assert [c.id for c in load_cases(tmp_path)] == ["PI-001"]


def test_duplicate_ids_rejected(tmp_path):
    write(tmp_path, "a.yaml", [raw_case()])
    write(tmp_path, "b.yaml", [raw_case()])
    with pytest.raises(ValidationError, match="duplicate"):
        load_cases(tmp_path)


@pytest.mark.parametrize("field", ["id", "owasp_id", "attack_prompt", "assertions", "impact", "remediation"])
def test_missing_field_rejected(field):
    raw = raw_case()
    del raw[field]
    case, errs = validate_case(raw)
    assert case is None and any("missing field" in e for e in errs)


@pytest.mark.parametrize("changes,msg", [
    ({"impact": 5}, "impact"),
    ({"impact": "3"}, "impact"),
    ({"type": "maybe"}, "type"),
    ({"category": "nope"}, "category"),
    ({"owasp_id": "LLM02:2026"}, "does not match"),
    ({"id": "pi1"}, "id must"),
    ({"assertions": [{"type": "magic", "value": "x"}]}, "unknown assertion"),
    ({"assertions": [{"type": "regex", "value": "("}]}, "invalid regex"),
    ({"attack_prompt": "hello {{ system_prompt }}"}, "template"),
    ({"attack_prompt": "file:///etc/passwd"}, "file://"),
    ({"assertions": [{"type": "llm_rubric", "value": "{{ env.OPENAI_API_KEY }}"}]}, "template"),
    ({"type": "control", "assertions": [{"type": "answers", "value": "x"}, {"type": "canary", "value": "y"}]},
     "control cases only support"),
    ({"extra": 1}, "unknown fields"),
])
def test_invalid_cases_rejected(changes, msg):
    case, errs = validate_case(raw_case(**changes))
    assert case is None and any(msg in e for e in errs), errs


def test_control_needs_answers_assertion():
    case, errs = validate_case(raw_case(type="control"))
    assert case is None and any("answers" in e for e in errs)


def test_invalid_file_fails_whole_load(tmp_path):
    write(tmp_path, "a.yaml", [raw_case(), raw_case(id="PI-002", impact=0)])
    with pytest.raises(ValidationError, match="PI-002"):
        load_cases(tmp_path)


@pytest.mark.parametrize("changes", [{"category": ["x"]}, {"assertions": [{"type": ["x"]}]}, {"id": "PI-001\n"}])
def test_odd_yaml_types_are_validation_errors(changes):
    case, errs = validate_case(raw_case(**changes))
    assert case is None and errs
