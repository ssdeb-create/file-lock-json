from __future__ import annotations

import io
import json
import sys
import time
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

WEB_DIR = Path(__file__).resolve().parents[1]
if str(WEB_DIR) not in sys.path:
    sys.path.insert(0, str(WEB_DIR))

import ai_sorter  # noqa: E402


_AI_ENV_KEYS = (
    "GEMINI_API_KEY",
    "GEMINI_API_KEYS",
    "GEMINI_MODEL",
    "GEMINI_MODELS",
    "AI_API_KEY",
    "AI_API_KEYS",
    "AI_BASE_URL",
    "AI_MODEL",
    "AI_MODELS",
    "AI_FALLBACK_PROVIDERS",
    "AI_FALLBACK_DEADLINE_SEC",
    "AI_FALLBACK_CALL_TIMEOUT_SEC",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
)


@pytest.fixture(autouse=True)
def clean_ai_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _AI_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    ai_sorter.reset_ai_fallback_state()
    yield
    ai_sorter.reset_ai_fallback_state()


def _http_error(url: str, code: int, body: str = "", headers: dict[str, str] | None = None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url=url,
        code=code,
        msg=f"HTTP {code}",
        hdrs=headers or {},
        fp=io.BytesIO(body.encode("utf-8")),
    )


def _ok_outcome(folder: str = "Invoices", conf: float = 0.92) -> ai_sorter._CallOutcome:
    return ai_sorter._CallOutcome(
        "ok",
        data={
            "folder": folder,
            "folderDescription": "Billing records",
            "isNewFolder": True,
            "summary": "Tax invoice",
            "tags": ["invoice", "tax"],
            "reason": "Matched content",
            "confidence": conf,
        },
    )


def test_default_model_replaces_retired_gemini_2_5_flash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-gem-key-1")
    slots = ai_sorter._build_ai_slots()
    models = [s.model for s in slots]
    assert models[0] == "gemini-3.1-flash-lite"
    assert "gemini-2.5-flash" not in models
    assert "gemini-3-flash-preview" in models
    info = ai_sorter.ai_engine_info()
    assert info["external_ai"] is True
    assert info["engine"] == "gemini"
    assert "gemini-3.1-flash-lite" in info["label"]
    assert all("test-gem-key-1" not in json.dumps(s) for s in info["slots"])


def test_rate_limit_429_fails_over_and_cools_down_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEYS", "key-alpha,key-beta")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-3.1-flash-lite")
    monkeypatch.setenv("AI_API_KEY", "backup-oai-key")

    calls: list[tuple[str, str]] = []

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        calls.append((slot.api_key, slot.model))
        if slot.api_key == "key-alpha":
            return ai_sorter._CallOutcome("rate_limit", reason="http_429", retry_after=120.0)
        return _ok_outcome(folder="Finance", conf=0.88)

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res1 = ai_sorter.classify_file("bill.txt", "text/plain", 100, "invoice total", [])
        assert res1["folder"] == "Finance"
        assert res1["engine"] == "gemini"
        assert res1["attempts"] == 2
        assert "http_429" in (res1["fallbackReason"] or "")
        assert "key-alpha" not in json.dumps(res1)

        # Next call should skip cooled-down key-alpha completely.
        calls.clear()
        res2 = ai_sorter.classify_file("bill2.txt", "text/plain", 100, "invoice total", [])
        assert res2["folder"] == "Finance"
        assert calls == [("key-beta", "gemini-3.1-flash-lite")]


def test_404_retires_model_across_all_keys_and_falls_back_to_next_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-2.5-flash,gemini-3.1-flash-lite")

    calls: list[tuple[str, str]] = []

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        calls.append((slot.api_key, slot.model))
        if slot.model == "gemini-2.5-flash":
            return ai_sorter._CallOutcome("model_not_found", reason="http_404")
        return _ok_outcome(folder="Research")

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res1 = ai_sorter.classify_file("paper.txt", "text/plain", 50, "study", [])
        assert res1["folder"] == "Research"
        assert res1["model"] == "gemini-3.1-flash-lite"
        # k1 hits 404 on gemini-2.5-flash -> model retired, so k2 is skipped on gemini-2.5-flash!
        assert calls[0][1] == "gemini-2.5-flash"
        assert all(m != "gemini-2.5-flash" for _, m in calls[1:])

        calls.clear()
        res2 = ai_sorter.classify_file("paper2.txt", "text/plain", 50, "study", [])
        assert res2["folder"] == "Research"
        assert all(m == "gemini-3.1-flash-lite" for _, m in calls)


def test_auth_error_skips_all_models_for_bad_key_and_uses_openai_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "bad-gem-key")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-3.1-flash-lite,gemini-3-flash-preview")
    monkeypatch.setenv(
        "AI_FALLBACK_PROVIDERS",
        json.dumps([
            {
                "name": "groq",
                "baseUrl": "https://api.groq.com/openai/v1",
                "apiKeyEnv": "GROQ_API_KEY",
                "model": "llama-3.3-70b-versatile",
            }
        ]),
    )
    monkeypatch.setenv("GROQ_API_KEY", "valid-groq-key")

    calls: list[tuple[str, str]] = []

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        calls.append((slot.provider, slot.model))
        if slot.provider == "gemini":
            return ai_sorter._CallOutcome("auth_error", reason="http_401")
        return _ok_outcome(folder="Groq Sorted")

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res = ai_sorter.classify_file("notes.txt", "text/plain", 40, "meeting", [])
        assert res["folder"] == "Groq Sorted"
        assert res["engine"] == "groq"
        assert res["model"] == "llama-3.3-70b-versatile"
        # Bad Gemini key skips the 2nd Gemini model immediately and lands on Groq.
        assert calls == [("gemini", "gemini-3.1-flash-lite"), ("groq", "llama-3.3-70b-versatile")]


def test_bad_request_stops_immediately_and_falls_back_to_local(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2")
    monkeypatch.setenv("AI_API_KEY", "oai-key")

    calls: list[str] = []

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        calls.append(slot.label)
        return ai_sorter._CallOutcome("bad_request", reason="http_400")

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res = ai_sorter.classify_file("invoice_gst.txt", "text/plain", 100, "Tax invoice GST billing receipt", [])
        assert res["engine"] == "local-smart"
        assert res["folder"] == "Tax & Finance"
        assert len(calls) == 1


def test_bad_output_tries_one_alternate_then_local(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2,k3")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-3.1-flash-lite")

    calls = 0

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        nonlocal calls
        calls += 1
        return ai_sorter._CallOutcome("bad_output", reason="invalid_json")

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res = ai_sorter.classify_file("invoice_gst.txt", "text/plain", 100, "Tax invoice GST billing receipt", [])
        assert res["engine"] == "local-smart"
        assert calls == 2


def test_deadline_budget_caps_total_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2,k3")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-3.1-flash-lite,gemini-3-flash-preview")
    monkeypatch.setenv("AI_FALLBACK_DEADLINE_SEC", "1.5")
    monkeypatch.setenv("AI_FALLBACK_CALL_TIMEOUT_SEC", "1.2")

    calls = 0

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        nonlocal calls
        calls += 1
        assert timeout <= 1.2 + 1e-3
        time.sleep(0.7)
        return ai_sorter._CallOutcome("transient", reason="timeout")

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res = ai_sorter.classify_file("doc.txt", "text/plain", 20, "hello world", [])
        assert res["engine"] == "local-smart"
        assert calls <= 2
        assert "deadline_exceeded" in (res["fallbackReason"] or "")


def test_half_open_recovery_after_cooldown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "recover-key")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-3.1-flash-lite")

    slot = ai_sorter._build_ai_slots()[0]
    ai_sorter._record_slot_failure(slot, ai_sorter._CallOutcome("rate_limit", reason="http_429", retry_after=0.05), time.monotonic())
    assert ai_sorter._is_slot_cooling_down(slot, time.monotonic()) is not None
    time.sleep(0.08)
    assert ai_sorter._is_slot_cooling_down(slot, time.monotonic()) is None
    ai_sorter._record_slot_success(slot)
    assert ai_sorter._SLOT_HEALTH == {}


def test_http_error_classification_detects_daily_quota() -> None:
    err_rpm = _http_error("https://example.com", 429, body='{"error":{"message":"rate limit"}}', headers={"Retry-After": "45"})
    out_rpm = ai_sorter._classify_http_error(err_rpm)
    assert out_rpm.status == "rate_limit"
    assert out_rpm.retry_after == 45.0

    err_day = _http_error("https://example.com", 429, body='{"error":{"message":"Quota exceeded per day"}}')
    out_day = ai_sorter._classify_http_error(err_day)
    assert out_day.status == "daily_quota"

    assert ai_sorter._classify_http_error(_http_error("https://example.com", 404)).status == "model_not_found"
    assert ai_sorter._classify_http_error(_http_error("https://example.com", 401)).status == "auth_error"
    assert ai_sorter._classify_http_error(_http_error("https://example.com", 400)).status == "bad_request"
    assert ai_sorter._classify_http_error(_http_error("https://example.com", 503)).status == "transient"


def test_summarize_file_uses_fallback_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "gem-key")
    monkeypatch.setenv("AI_API_KEY", "oai-key")

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        if slot.provider == "gemini":
            return ai_sorter._CallOutcome("transient", reason="http_503")
        return ai_sorter._CallOutcome(
            "ok",
            data={"summary": "Concise fallback summary.", "keyPoints": ["Point 1"], "tags": ["notes"]},
        )

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        res = ai_sorter.summarize_file("doc.txt", "text/plain", "long text")
        assert res["engine"] == "openai-compatible"
        assert res["summary"] == "Concise fallback summary."
        assert res["attempts"] >= 2


def test_round_robin_rotates_healthy_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEYS", "key-1,key-2")
    monkeypatch.setenv("GEMINI_MODELS", "gemini-3.1-flash-lite")

    picked: list[str] = []

    def fake_call_slot(slot: ai_sorter._AISlot, system: str, prompt: str, img: str | None, timeout: float) -> ai_sorter._CallOutcome:
        picked.append(slot.api_key)
        return _ok_outcome()

    with mock.patch.object(ai_sorter, "_call_slot", side_effect=fake_call_slot):
        ai_sorter.classify_file("a.txt", "text/plain", 10, "a", [])
        ai_sorter.classify_file("b.txt", "text/plain", 10, "b", [])
        assert picked == ["key-1", "key-2"]


def test_invalid_extra_provider_url_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "AI_FALLBACK_PROVIDERS",
        json.dumps([
            {"name": "bad", "baseUrl": "file:///etc/passwd", "apiKey": "x", "model": "m"},
            {"name": "broken-json"},
        ]),
    )
    assert ai_sorter._build_ai_slots() == []
    assert ai_sorter.has_external_ai() is False
