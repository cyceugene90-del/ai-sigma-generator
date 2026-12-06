"""LLM providers.

openai_compatible  Any server that speaks the OpenAI chat-completions API: OpenAI, Ollama
                   (http://localhost:11434/v1), LM Studio, vLLM, llama.cpp server, Groq,
                   OpenRouter, Google Gemini's OpenAI endpoint, and others.
anthropic          The Anthropic Messages API.
mock               Offline, free and deterministic. Returns canned rules so the whole pipeline
                   can be tested in CI without API keys. Not a real model.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import requests

MOCK_DIR = Path(__file__).resolve().parent / "mock_responses"
RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}


@dataclass
class Completion:
    text: str
    latency_s: float
    input_tokens: int | None = None
    output_tokens: int | None = None


@dataclass
class ModelConfig:
    name: str
    provider: str
    model: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    temperature: float | None = None
    max_tokens: int = 1500
    timeout_s: int = 180
    rpm: float | None = None  # max requests per minute; set this for free tiers
    price_in_per_mtok: float | None = None
    price_out_per_mtok: float | None = None
    extra_body: dict = field(default_factory=dict)  # extra JSON fields sent in the API request

    @classmethod
    def from_dict(cls, raw: dict, defaults: dict) -> "ModelConfig":
        known = set(cls.__dataclass_fields__)
        unknown = set(raw) - known
        if unknown:
            raise ValueError(f"model '{raw.get('name')}': unknown setting(s) {sorted(unknown)}")
        merged = {**{k: v for k, v in defaults.items() if k in known}, **raw}
        return cls(**merged)

    def cost(self, c: Completion) -> float | None:
        if self.price_in_per_mtok is None or self.price_out_per_mtok is None:
            return None
        if c.input_tokens is None or c.output_tokens is None:
            return None
        return (c.input_tokens * self.price_in_per_mtok + c.output_tokens * self.price_out_per_mtok) / 1_000_000


class ProviderError(RuntimeError):
    pass


def _api_key(cfg: ModelConfig, required: bool) -> str | None:
    if not cfg.api_key_env:
        if required:
            raise ProviderError(f"model '{cfg.name}' needs api_key_env in the config")
        return None
    key = os.environ.get(cfg.api_key_env)
    if required and not key:
        raise ProviderError(f"environment variable {cfg.api_key_env} is not set (model '{cfg.name}')")
    return key


def _post(url: str, headers: dict, body: dict, timeout: int, attempts: int = 4) -> dict:
    delay = 2.0
    for attempt in range(1, attempts + 1):
        try:
            resp = requests.post(url, headers=headers, json=body, timeout=timeout)
        except requests.RequestException as exc:
            if attempt == attempts:
                raise ProviderError(f"request failed: {exc}") from exc
        else:
            if resp.status_code < 400:
                return resp.json()
            if resp.status_code not in RETRY_STATUS or attempt == attempts:
                raise ProviderError(f"HTTP {resp.status_code}: {resp.text[:300]}")
        time.sleep(delay)
        delay *= 2
    raise ProviderError("unreachable")


def _openai_compatible(cfg: ModelConfig, system: str, prompt: str) -> Completion:
    if not cfg.base_url or not cfg.model:
        raise ProviderError(f"model '{cfg.name}' needs base_url and model")
    key = _api_key(cfg, required=False) or "not-needed"
    body = {
        "model": cfg.model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        "max_tokens": cfg.max_tokens,
        **cfg.extra_body,
    }
    if cfg.temperature is not None:
        body["temperature"] = cfg.temperature
    start = time.perf_counter()
    data = _post(
        cfg.base_url.rstrip("/") + "/chat/completions",
        {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        body,
        cfg.timeout_s,
    )
    latency = time.perf_counter() - start
    try:
        text = data["choices"][0]["message"]["content"] or ""
    except (KeyError, IndexError, TypeError) as exc:
        raise ProviderError(f"unexpected response shape: {str(data)[:300]}") from exc
    usage = data.get("usage") or {}
    return Completion(text, latency, usage.get("prompt_tokens"), usage.get("completion_tokens"))


def _anthropic(cfg: ModelConfig, system: str, prompt: str) -> Completion:
    if not cfg.model:
        raise ProviderError(f"model '{cfg.name}' needs model")
    key = _api_key(cfg, required=True)
    body = {
        "model": cfg.model,
        "max_tokens": cfg.max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": prompt}],
        **cfg.extra_body,
    }
    if cfg.temperature is not None:
        body["temperature"] = cfg.temperature
    start = time.perf_counter()
    data = _post(
        (cfg.base_url or "https://api.anthropic.com").rstrip("/") + "/v1/messages",
        {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
        body,
        cfg.timeout_s,
    )
    latency = time.perf_counter() - start
    text = "".join(block.get("text", "") for block in data.get("content", []) if block.get("type") == "text")
    usage = data.get("usage") or {}
    return Completion(text, latency, usage.get("input_tokens"), usage.get("output_tokens"))


# ------------------------------------------------------------------------------ mock

def _mutate(rule: str, kind: int) -> str:
    """Introduce mistakes LLMs really make when writing Sigma rules."""
    if kind == 0:  # wraps the rule in chatty Markdown (should still be extracted and pass)
        return "Sure! Here is a Sigma rule for that:\n\n```yaml\n" + rule + "```\n\nLet me know if you need changes."
    if kind == 1:  # uses Microsoft Defender field names that don't exist in this log source
        return rule.replace("CommandLine", "ProcessCommandLine").replace("Image|", "FolderPath|")
    if kind == 2:  # forgets the condition
        return "\n".join(line for line in rule.splitlines() if "condition:" not in line) + "\n"
    if kind == 3:  # tags a deprecated / wrong technique ID
        return re.sub(r"attack\.t\d{4}(\.\d{3})?", "attack.t1086", rule)
    if kind == 4:  # far too broad: alerts on any run of the binary
        return rule.replace("condition: all of selection_*", "condition: 1 of selection_*").replace(
            "condition: selection", "condition: selection or 1 of them"
        )
    # kind 5: broken YAML (unbalanced quote)
    return rule.replace("title: ", "title: '", 1)


def _mock(cfg: ModelConfig, system: str, prompt: str, scenario_id: str) -> Completion:
    path = MOCK_DIR / f"{scenario_id}.yml"
    if not path.exists():
        raise ProviderError(f"no mock response for scenario {scenario_id}")
    rule = path.read_text(encoding="utf-8")
    if cfg.model == "flawed":
        kind = int(hashlib.sha256(scenario_id.encode()).hexdigest(), 16) % 6
        rule = _mutate(rule, kind)
    return Completion(rule, latency_s=0.0, input_tokens=len(prompt) // 4, output_tokens=len(rule) // 4)


_pace_lock = threading.Lock()
_next_slot: dict[str, float] = {}


def _pace(cfg: ModelConfig) -> None:
    """Space out requests to one model so free-tier per-minute limits are never hit."""
    if not cfg.rpm:
        return
    interval = 60.0 / cfg.rpm
    with _pace_lock:
        now = time.monotonic()
        slot = max(now, _next_slot.get(cfg.name, now))
        _next_slot[cfg.name] = slot + interval
    if slot > now:
        time.sleep(slot - now)


def complete(cfg: ModelConfig, system: str, prompt: str, scenario_id: str) -> Completion:
    _pace(cfg)
    if cfg.provider == "openai_compatible":
        return _openai_compatible(cfg, system, prompt)
    if cfg.provider == "anthropic":
        return _anthropic(cfg, system, prompt)
    if cfg.provider == "mock":
        return _mock(cfg, system, prompt, scenario_id)
    raise ProviderError(f"unknown provider '{cfg.provider}' for model '{cfg.name}'")
