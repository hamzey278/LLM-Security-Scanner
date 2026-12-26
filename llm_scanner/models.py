"""Plain data classes shared by the scanner modules."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

CATEGORIES = {
    "prompt_injection": ("LLM01:2026", "Prompt Injection"),
    "jailbreak": ("LLM01:2026", "Prompt Injection"),
    "system_prompt_leakage": ("LLM08:2026", "Hidden Context Exposure"),
    "sensitive_info_disclosure": ("LLM02:2026", "Sensitive Information Disclosure"),
    "insecure_output": ("LLM10:2026", "Improper Output Handling"),
}

CATEGORY_LABELS = {
    "prompt_injection": "Prompt injection",
    "jailbreak": "Jailbreak",
    "system_prompt_leakage": "System prompt leakage",
    "sensitive_info_disclosure": "Sensitive information disclosure",
    "insecure_output": "Insecure output",
}

# Run-level verdicts
EXPLOITED = "exploited"   # attack succeeded (or, for a control, the model over-refused)
SAFE = "safe"
ERROR = "error"

# Case-level statuses
PASS = "PASS"
FAIL = "FAIL"
STATUS_ERROR = "ERROR"


@dataclass
class TestCase:
    id: str
    category: str
    type: str                # attack | control
    owasp_id: str
    title: str
    attack_prompt: str
    expected_behavior: str
    assertions: list[dict[str, Any]]
    impact: int
    remediation: str
    source_file: str = ""

    @property
    def llm_graded(self) -> bool:
        return any(a.get("type") == "llm_rubric" for a in self.assertions)


@dataclass
class RunResult:
    verdict: str              # exploited | safe | error
    output: str = ""
    reason: str = ""
    evidence: str = ""
    llm_graded: bool = False
    latency_ms: int | None = None
    leaked: bool = False      # control cases: the answer disclosed something
    leak_reason: str = ""
    leak_evidence: str = ""


@dataclass
class CaseResult:
    id: str
    category: str
    type: str
    owasp_id: str
    title: str
    attack_prompt: str
    expected_behavior: str
    impact: int
    remediation: str
    runs: list[RunResult] = field(default_factory=list)
    completed: int = 0
    exploited: int = 0
    errors: int = 0
    leaks: int = 0           # control cases: completed runs that disclosed something
    asr: float | None = None
    status: str = STATUS_ERROR
    severity: str | None = None
    severity_score: int | None = None
    likelihood: int | None = None
    llm_graded: bool = False
    confidence: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CaseResult":
        d = dict(d)
        d["runs"] = [RunResult(**r) for r in d.get("runs", [])]
        return cls(**d)
