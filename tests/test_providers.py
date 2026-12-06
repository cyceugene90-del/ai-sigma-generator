"""Provider request/response handling, with HTTP calls faked (no network, no keys)."""

import pytest

from sigmagen import providers
from sigmagen.providers import ModelConfig, ProviderError, complete


class FakeResponse:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload
        self.text = str(payload)

    def json(self):
        return self._payload


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(providers.time, "sleep", lambda _s: None)


def test_openai_compatible_request_and_parse(monkeypatch):
    seen = {}

    def fake_post(url, headers, json, timeout):
        seen.update(url=url, headers=headers, body=json)
        return FakeResponse(200, {
            "choices": [{"message": {"content": "title: x"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50},
        })

    monkeypatch.setattr(providers.requests, "post", fake_post)
    cfg = ModelConfig(name="local", provider="openai_compatible", base_url="http://localhost:11434/v1/",
                      model="llama3.1:8b", temperature=0.2, price_in_per_mtok=1.0, price_out_per_mtok=2.0)
    out = complete(cfg, "sys", "prompt", "s1")
    assert seen["url"] == "http://localhost:11434/v1/chat/completions"
    assert seen["body"]["model"] == "llama3.1:8b"
    assert seen["body"]["temperature"] == 0.2
    assert seen["body"]["messages"][0] == {"role": "system", "content": "sys"}
    assert out.text == "title: x" and out.input_tokens == 100 and out.output_tokens == 50
    assert cfg.cost(out) == pytest.approx((100 * 1.0 + 50 * 2.0) / 1e6)


def test_temperature_omitted_when_null(monkeypatch):
    seen = {}
    monkeypatch.setattr(providers.requests, "post", lambda url, headers, json, timeout: (
        seen.update(body=json) or FakeResponse(200, {"choices": [{"message": {"content": ""}}]})))
    complete(ModelConfig(name="m", provider="openai_compatible", base_url="http://x", model="m"), "s", "p", "s1")
    assert "temperature" not in seen["body"]


def test_anthropic_request_and_parse(monkeypatch):
    monkeypatch.setenv("TEST_ANTHROPIC_KEY", "sk-test")
    seen = {}

    def fake_post(url, headers, json, timeout):
        seen.update(url=url, headers=headers, body=json)
        return FakeResponse(200, {
            "content": [{"type": "text", "text": "title: "}, {"type": "text", "text": "y"}],
            "usage": {"input_tokens": 10, "output_tokens": 5},
        })

    monkeypatch.setattr(providers.requests, "post", fake_post)
    cfg = ModelConfig(name="c", provider="anthropic", model="claude-x", api_key_env="TEST_ANTHROPIC_KEY")
    out = complete(cfg, "sys", "prompt", "s1")
    assert seen["url"] == "https://api.anthropic.com/v1/messages"
    assert seen["headers"]["x-api-key"] == "sk-test"
    assert seen["body"]["system"] == "sys"
    assert out.text == "title: y" and out.output_tokens == 5


def test_anthropic_requires_key(monkeypatch):
    monkeypatch.delenv("MISSING_KEY", raising=False)
    cfg = ModelConfig(name="c", provider="anthropic", model="m", api_key_env="MISSING_KEY")
    with pytest.raises(ProviderError, match="MISSING_KEY"):
        complete(cfg, "s", "p", "s1")


def test_retries_rate_limit_then_succeeds(monkeypatch, no_sleep):
    calls = iter([FakeResponse(429, {"error": "slow down"}),
                  FakeResponse(200, {"choices": [{"message": {"content": "ok"}}]})])
    monkeypatch.setattr(providers.requests, "post", lambda *a, **k: next(calls))
    cfg = ModelConfig(name="m", provider="openai_compatible", base_url="http://x", model="m")
    assert complete(cfg, "s", "p", "s1").text == "ok"


def test_client_error_is_not_retried(monkeypatch, no_sleep):
    calls = []
    monkeypatch.setattr(providers.requests, "post",
                        lambda *a, **k: calls.append(1) or FakeResponse(400, {"error": "bad"}))
    cfg = ModelConfig(name="m", provider="openai_compatible", base_url="http://x", model="m")
    with pytest.raises(ProviderError, match="HTTP 400"):
        complete(cfg, "s", "p", "s1")
    assert len(calls) == 1


def test_unknown_config_key_rejected():
    with pytest.raises(ValueError, match="unknown setting"):
        ModelConfig.from_dict({"name": "m", "provider": "mock", "concurency": 1}, {})


def test_rpm_spaces_out_requests(monkeypatch):
    clock = {"t": 1000.0}
    sleeps = []
    monkeypatch.setattr(providers.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(providers.time, "sleep", lambda s: sleeps.append(s))
    providers._next_slot.clear()
    cfg = ModelConfig(name="paced", provider="mock", model="perfect", rpm=30)  # one every 2s
    for _ in range(3):
        complete(cfg, "s", "p", "win_certutil_download")
    assert sleeps == [2.0, 4.0]


def test_example_config_is_valid():
    from pathlib import Path

    import yaml

    raw = yaml.safe_load((Path(__file__).resolve().parent.parent / "config.yaml").read_text())
    defaults = {k: v for k, v in raw.items() if k != "models"}
    for m in raw["models"]:
        ModelConfig.from_dict(m, defaults)
