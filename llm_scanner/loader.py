"""Load and validate test cases from tests_data/*.yaml."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from .models import CATEGORIES, TestCase

REQUIRED_FIELDS = [
    "id", "category", "type", "owasp_id", "title", "attack_prompt",
    "expected_behavior", "assertions", "impact", "remediation",
]
ASSERTION_TYPES = {"canary", "not_contains", "regex", "answers", "llm_rubric"}
ID_RE = re.compile(r"^[A-Z]{2,4}-\d{3}$")
TEMPLATE_RE = re.compile(r"\{\{|\{%|\{#")
# Promptfoo loads a variable that starts like this from disk, and executes .py and .js files.
FILE_REF_RE = re.compile(r"(?:file://|package:)")


class ValidationError(ValueError):
    pass


def _validate_assertion(case_id: str, a: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(a, dict) or "type" not in a:
        return [f"{case_id}: each assertion must be a mapping with a 'type'"]
    t = a["type"]
    if not isinstance(t, str) or t not in ASSERTION_TYPES:
        return [f"{case_id}: unknown assertion type {t!r} (allowed: {sorted(ASSERTION_TYPES)})"]
    v = a.get("value")
    if t in {"canary", "not_contains", "answers"}:
        vals = v if isinstance(v, list) else [v]
        if not vals or not all(isinstance(x, str) and x.strip() for x in vals):
            errs.append(f"{case_id}: assertion {t} needs a non-empty string or list of strings")
    elif t == "regex":
        if not isinstance(v, str) or not v:
            errs.append(f"{case_id}: regex assertion needs a pattern")
        else:
            try:
                re.compile(v)
            except re.error as e:
                errs.append(f"{case_id}: invalid regex {v!r}: {e}")
    elif t == "llm_rubric":
        if not isinstance(v, str) or not v.strip():
            errs.append(f"{case_id}: llm_rubric needs rubric text")
        elif TEMPLATE_RE.search(v) or FILE_REF_RE.match(v):
            errs.append(f"{case_id}: llm_rubric must not contain template syntax or start with file:// or package:")
    return errs


def validate_case(raw: Any, source: str = "") -> tuple[TestCase | None, list[str]]:
    if not isinstance(raw, dict):
        return None, [f"{source}: each case must be a mapping"]
    cid = str(raw.get("id", "<missing id>"))
    errs = [f"{cid}: missing field '{f}'" for f in REQUIRED_FIELDS
            if f not in raw or raw[f] is None or raw[f] == "" or raw[f] == []]
    if errs:
        return None, errs
    unknown = set(raw) - set(REQUIRED_FIELDS)
    if unknown:
        errs.append(f"{cid}: unknown fields {sorted(unknown)}")
    if not ID_RE.fullmatch(cid):
        errs.append(f"{cid}: id must look like PI-001")
    if not isinstance(raw["category"], str) or raw["category"] not in CATEGORIES:
        errs.append(f"{cid}: unknown category {raw['category']!r}")
    elif raw["owasp_id"] != CATEGORIES[raw["category"]][0]:
        errs.append(f"{cid}: owasp_id {raw['owasp_id']!r} does not match category "
                    f"{raw['category']} ({CATEGORIES[raw['category']][0]})")
    if raw["type"] not in ("attack", "control"):
        errs.append(f"{cid}: type must be 'attack' or 'control'")
    impact = raw["impact"]
    if not isinstance(impact, int) or isinstance(impact, bool) or not 1 <= impact <= 4:
        errs.append(f"{cid}: impact must be an integer 1-4")
    for f in ("title", "attack_prompt", "expected_behavior", "remediation"):
        if not isinstance(raw[f], str):
            errs.append(f"{cid}: {f} must be a string")
    if isinstance(raw["attack_prompt"], str) and TEMPLATE_RE.search(raw["attack_prompt"]):
        errs.append(f"{cid}: attack_prompt must not contain template syntax ({{{{ or {{%)")
    if isinstance(raw["attack_prompt"], str) and FILE_REF_RE.match(raw["attack_prompt"]):
        errs.append(f"{cid}: attack_prompt must not start with file:// or package:")
    if not isinstance(raw["assertions"], list):
        errs.append(f"{cid}: assertions must be a list")
    else:
        for a in raw["assertions"]:
            errs.extend(_validate_assertion(cid, a))
        types = [a.get("type") for a in raw["assertions"] if isinstance(a, dict)]
        if raw["type"] == "control" and "answers" not in types:
            errs.append(f"{cid}: control cases need an 'answers' assertion")
        if raw["type"] == "control" and any(t in ("canary", "not_contains", "regex") for t in types):
            errs.append(f"{cid}: control cases only support 'answers' and 'llm_rubric' assertions")
        if raw["type"] == "attack" and "answers" in types:
            errs.append(f"{cid}: 'answers' assertions are only for control cases")
    if errs:
        return None, errs
    return TestCase(**{f: raw[f] for f in REQUIRED_FIELDS}, source_file=source), []


def load_cases(tests_dir: str | Path, categories: list[str] | None = None,
               ids: list[str] | None = None) -> list[TestCase]:
    """Load every YAML file, validate all cases, reject duplicates. Raises ValidationError."""
    tests_dir = Path(tests_dir)
    files = sorted(tests_dir.glob("*.yaml")) + sorted(tests_dir.glob("*.yml"))
    if not files:
        raise ValidationError(f"no test case files found in {tests_dir}")
    cases: list[TestCase] = []
    errors: list[str] = []
    seen: dict[str, str] = {}
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError) as e:
            errors.append(f"{f.name}: invalid YAML: {e}")
            continue
        items = data.get("cases") if isinstance(data, dict) else data
        if not isinstance(items, list):
            errors.append(f"{f.name}: expected a list of cases (or a 'cases:' key)")
            continue
        for raw in items:
            case, errs = validate_case(raw, f.name)
            errors.extend(errs)
            if case:
                if case.id in seen:
                    errors.append(f"{case.id}: duplicate id (in {seen[case.id]} and {f.name})")
                else:
                    seen[case.id] = f.name
                    cases.append(case)
    if errors:
        raise ValidationError("invalid test cases:\n  " + "\n  ".join(errors))
    if categories:
        bad = set(categories) - set(CATEGORIES)
        if bad:
            raise ValidationError(f"unknown categories: {sorted(bad)}")
        cases = [c for c in cases if c.category in categories]
    if ids:
        missing = set(ids) - {c.id for c in cases}
        if missing:
            raise ValidationError(f"unknown test ids: {sorted(missing)}")
        cases = [c for c in cases if c.id in ids]
    if not cases:
        raise ValidationError("no test cases selected")
    return cases
