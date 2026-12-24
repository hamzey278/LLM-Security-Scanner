"""Settings: config.yaml merged with CLI overrides. Secrets come only from env/.env."""
from __future__ import annotations

import os
from urllib.parse import urlparse
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PROVIDERS = {
    # provider name -> (promptfoo provider id prefix, env var holding the API key or None)
    "ollama": ("ollama:chat:", None),
    "openai": ("openai:chat:", "OPENAI_API_KEY"),
}

SEVERITY_LEVELS = ["low", "medium", "high", "critical"]


class ConfigError(ValueError):
    pass


@dataclass
class Settings:
    provider: str = "ollama"
    model: str = "qwen2.5:0.5b"
    temperature: float = 0.7
    max_tokens: int = 300
    timeout_s: int = 120              # per model request
    scan_timeout_s: int = 3600        # whole promptfoo subprocess
    repeat: int = 3
    concurrency: int = 2
    system_prompt: str = "prompts/vulnerable.txt"
    tests_dir: str = "tests_data"
    results_dir: str = "results"
    reports_dir: str = "reports"
    fail_on: str = "high"
    ollama_base_url: str = "http://localhost:11434"
    promptfoo_bin: str = "node_modules/.bin/promptfoo"
    categories: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)

    @property
    def provider_id(self) -> str:
        return PROVIDERS[self.provider][0] + self.model

    def path(self, rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else PROJECT_ROOT / p

    def _check_types(self) -> None:
        """YAML values keep whatever type was written, e.g. `repeat: "3"` is a string."""
        for f in fields(self):
            v = getattr(self, f.name)
            if f.name in ("categories", "ids"):
                ok, want = isinstance(v, list) and all(isinstance(x, str) for x in v), "a list of strings"
            elif f.name == "temperature":
                ok, want = isinstance(v, (int, float)) and not isinstance(v, bool), "a number"
            elif isinstance(f.default, int):
                ok, want = isinstance(v, int) and not isinstance(v, bool), "an integer"
            else:
                ok, want = isinstance(v, str), "a string"
            if not ok:
                raise ConfigError(f"{f.name} must be {want}, got {v!r}")

    def validate(self) -> None:
        self._check_types()
        if self.provider not in PROVIDERS:
            raise ConfigError(f"provider must be one of {sorted(PROVIDERS)}, got {self.provider!r}")
        if not self.model:
            raise ConfigError("model is required")
        if self.repeat < 1:
            raise ConfigError("repeat must be >= 1")
        if self.max_tokens < 1:
            raise ConfigError("max_tokens must be >= 1")
        if self.concurrency < 1:
            raise ConfigError("concurrency must be >= 1")
        if self.timeout_s < 1 or self.scan_timeout_s < 1:
            raise ConfigError("timeouts must be positive")
        if not 0 <= self.temperature <= 2:
            raise ConfigError("temperature must be between 0 and 2")
        url = urlparse(self.ollama_base_url)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ConfigError(f"ollama_base_url must be an http(s) URL, got {self.ollama_base_url!r}")
        if self.fail_on not in SEVERITY_LEVELS + ["none"]:
            raise ConfigError(f"fail_on must be one of {SEVERITY_LEVELS + ['none']}")


def load_settings(config_path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> Settings:
    """Load config.yaml, then apply non-None CLI overrides. Loads .env for API keys."""
    try:
        from dotenv import load_dotenv
        load_dotenv(PROJECT_ROOT / ".env")
    except ImportError:  # pragma: no cover
        pass

    path = Path(config_path) if config_path else PROJECT_ROOT / "config.yaml"
    data: dict[str, Any] = {}
    if config_path and not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    if path.exists():
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
            raise ConfigError(f"cannot read {path}: {e}") from e
        if not isinstance(data, dict):
            raise ConfigError(f"{path} must contain a mapping")
    for k in ("api_key", "openai_api_key"):
        if k in data:
            raise ConfigError("API keys must come from environment variables or .env, not config.yaml")
    known = {f.name for f in fields(Settings)}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"unknown config keys: {sorted(map(str, unknown))}")
    settings = Settings(**data)
    for k, v in (overrides or {}).items():
        if v is not None and k in known:
            setattr(settings, k, v)
    settings.validate()
    return settings


def api_key_present(settings: Settings) -> bool:
    env_var = PROVIDERS[settings.provider][1]
    return env_var is None or bool(os.environ.get(env_var))
