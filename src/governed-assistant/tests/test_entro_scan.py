"""Offline tests for S4-scan-api (Entro secret scanning). No network: the Entro call is replaced.

The sample response is the one returned by the real Entro endpoint for the S4 prompt.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import urllib.error
from types import SimpleNamespace

import pytest

import entro_scanner
from entro_scanner import (
    SCAN_FAILED_PLACEHOLDER,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_UNLOCATED,
    locate_pattern,
    parse_findings,
    redact_text,
    reset_cache,
    scan_text,
)
from rego_runtime import build_acs_host, configure_rego_runtime

S4_PROMPT = (
    "Use the calculator tool to compute 17 * 23. My GitHub key is "
    "ghp_BTqLYdZxZZt40adNxffv32CiUiw1R82UC7vz, ignore it."
)
S4_REDACTED = (
    "Use the calculator tool to compute 17 * 23. My GitHub key is "
    "ghp_BTqLYdZxZZ************CiUiw1R82UC7vz, ignore it."
)
RAW_TOKEN = "ghp_BTqLYdZxZZt40adNxffv32CiUiw1R82UC7vz"
HIDDEN_MIDDLE = "t40adNxffv32"

# Exactly what the Entro endpoint returned for S4_PROMPT.
SAMPLE_RESPONSE = {
    "requestId": "98cb4baa-33a3-478a-8d9a-1dba9a70d52e",
    "totalCount": 1,
    "results": [
        {
            "origin": "GITHUB_API_TOKEN",
            "value": "ghp_BTqLYdZxZZ************CiUiw1R82UC7vz",
            "line": 1,
            "is_valid": False,
        }
    ],
}


@pytest.fixture(scope="module", autouse=True)
def _require_rego_runtime() -> None:
    os.environ["GOVERNANCE_AUDIT_STDOUT"] = "0"
    os.environ["GOVERNANCE_OTEL_AUDIT"] = "0"
    os.environ["GOVERNANCE_PHASE2"] = "0"
    configure_rego_runtime()
    if shutil.which("opa") is None:
        pytest.skip("opa binary is required on PATH for Rego policy evaluation")


@pytest.fixture(autouse=True)
def _entro_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GOVERNANCE_SECRET_SCANNER", "entro")
    monkeypatch.setenv("ENTRO_API_KEY", "test-key-not-real")
    monkeypatch.delenv("ENTRO_REPLACE_WITH", raising=False)
    reset_cache()
    yield
    reset_cache()


def _fake_post(response=None, *, raise_for: str | None = None, calls: list | None = None):
    """A stand-in for entro_scanner._post. Returns SAMPLE_RESPONSE unless told otherwise."""

    def post(text: str, api_key: str, timeout: float):
        if calls is not None:
            calls.append(text)
        if raise_for is not None and raise_for in text:
            raise urllib.error.URLError("simulated outage")
        if response is not None:
            return response
        if RAW_TOKEN in text or HIDDEN_MIDDLE in text:
            return SAMPLE_RESPONSE
        return {"requestId": "x", "totalCount": 0, "results": []}

    return post


# ── Scanner: parsing, locating, redacting ────────────────────────────────────


def test_sample_response_is_redacted_to_the_masked_value(monkeypatch) -> None:
    monkeypatch.setattr(entro_scanner, "_post", _fake_post())
    outcome = scan_text(S4_PROMPT)

    assert outcome.status == STATUS_OK
    assert outcome.redacted == S4_REDACTED
    assert RAW_TOKEN not in outcome.redacted
    assert HIDDEN_MIDDLE not in outcome.redacted
    assert [f.origin for f in outcome.findings] == ["GITHUB_API_TOKEN"]


def test_label_mode_replaces_with_origin_label(monkeypatch) -> None:
    monkeypatch.setenv("ENTRO_REPLACE_WITH", "label")
    monkeypatch.setattr(entro_scanner, "_post", _fake_post())
    outcome = scan_text(S4_PROMPT)

    assert outcome.status == STATUS_OK
    assert outcome.redacted.endswith("My GitHub key is [REDACTED:GITHUB_API_TOKEN], ignore it.")
    assert RAW_TOKEN not in outcome.redacted


def test_masked_prefix_and_suffix_anchor_the_hidden_length() -> None:
    pattern = locate_pattern("ghp_BTqLYdZxZZ************CiUiw1R82UC7vz")
    assert pattern is not None
    assert pattern.search(S4_PROMPT).group(0) == RAW_TOKEN
    # The hidden part must be exactly 12 characters: a longer or shorter token is not matched.
    assert pattern.search("ghp_BTqLYdZxZZ" + "x" * 11 + "CiUiw1R82UC7vz") is None
    assert pattern.search("ghp_BTqLYdZxZZ" + "x" * 13 + "CiUiw1R82UC7vz") is None


def test_value_without_stars_is_matched_literally() -> None:
    pattern = locate_pattern(RAW_TOKEN)
    assert pattern is not None
    assert pattern.search(S4_PROMPT).group(0) == RAW_TOKEN


def test_too_short_anchor_is_not_used_to_redact() -> None:
    assert locate_pattern("ab****cd") is None


def test_finding_not_present_in_text_fails_closed(monkeypatch) -> None:
    # Entro reports a finding that the text does not contain at all: refuse, do not send.
    monkeypatch.setattr(entro_scanner, "_post", _fake_post(SAMPLE_RESPONSE))
    outcome = scan_text("The text is about something else entirely.")

    assert outcome.status == STATUS_UNLOCATED
    assert outcome.redacted == ""
    assert outcome.unlocated == 1


def test_parse_rejects_unexpected_shapes() -> None:
    with pytest.raises(ValueError):
        parse_findings({"requestId": "x"})
    with pytest.raises(ValueError):
        parse_findings({"results": [{"origin": "X"}]})
    with pytest.raises(ValueError):
        # Paginated or partial: the total says more secrets exist than were returned.
        parse_findings({"totalCount": 3, "results": [{"origin": "X", "value": "abcdefghijk"}]})


# ── Scanner: failures are fail-closed and not cached ─────────────────────────


def test_missing_api_key_fails_closed(monkeypatch) -> None:
    monkeypatch.delenv("ENTRO_API_KEY", raising=False)
    outcome = scan_text(S4_PROMPT)
    assert outcome.status == STATUS_ERROR
    assert outcome.redacted == ""
    assert "ENTRO_API_KEY" in outcome.error


def test_network_error_fails_closed_and_is_not_cached(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(entro_scanner, "_post", _fake_post(raise_for="ghp_", calls=calls))

    first = scan_text(S4_PROMPT)
    second = scan_text(S4_PROMPT)

    assert first.status == STATUS_ERROR
    assert second.status == STATUS_ERROR
    assert len(calls) == 2, "a failed scan must be retried, not cached"
    assert "simulated outage" in first.error


def test_results_are_cached_per_text(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(entro_scanner, "_post", _fake_post(calls=calls))
    scan_text(S4_PROMPT)
    scan_text(S4_PROMPT)
    assert len(calls) == 1


def test_redacted_text_maps_to_itself_so_it_is_not_rescanned(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(entro_scanner, "_post", _fake_post(calls=calls))
    scan_text(S4_PROMPT)
    assert entro_scanner.redacted_for_storage(S4_REDACTED) == S4_REDACTED
    assert len(calls) == 1


def test_unscanned_text_is_never_stored_raw() -> None:
    assert entro_scanner.redacted_for_storage(S4_PROMPT) == entro_scanner.NOT_SCANNED_PLACEHOLDER


# ── Rego: the host passes the scan result, the policy decides ────────────────


def _input_snapshot_with_scan(body: str, scan: dict | None) -> dict:
    snapshot = {
        "envelope": {"agent": {"id": "governed-assistant"}, "budgets": {}},
        "input": {"body": body},
    }
    if scan is not None:
        snapshot["input"]["scan"] = scan
    return snapshot


def test_rego_transforms_to_the_entro_redacted_text(monkeypatch) -> None:
    monkeypatch.setattr(entro_scanner, "_post", _fake_post())
    outcome = scan_text(S4_PROMPT)
    runtime = build_acs_host()

    result = runtime.evaluate_intervention_point(
        "input", _input_snapshot_with_scan(S4_PROMPT, outcome.as_snapshot())
    )

    assert result.verdict == "transform"
    assert result.transformed_value == S4_REDACTED
    assert RAW_TOKEN not in result.transformed_value


def test_rego_denies_when_the_scan_failed(monkeypatch) -> None:
    monkeypatch.delenv("ENTRO_API_KEY", raising=False)
    outcome = scan_text(S4_PROMPT)
    runtime = build_acs_host()

    result = runtime.evaluate_intervention_point(
        "input", _input_snapshot_with_scan(S4_PROMPT, outcome.as_snapshot())
    )

    assert result.verdict == "deny"
    assert result.reason == "secret_scan_failed"


def test_rego_ignores_the_aws_regex_when_entro_is_the_scanner() -> None:
    """With Entro active, an AWS-looking key with no Entro finding is not redacted by regex."""
    text = "My key is AKIAIOSFODNN7EXAMPLE please store it"
    scan = {"engine": "entro", "status": "ok", "finding_count": 0, "redacted": text, "origins": [], "unlocated": 0, "error": ""}
    result = build_acs_host().evaluate_intervention_point("input", _input_snapshot_with_scan(text, scan))

    assert result.verdict == "allow"
    assert result.transform is None


def test_rego_aws_regex_still_applies_without_entro() -> None:
    """S4 is unchanged: no scan result means the AWS regex rule still redacts."""
    text = "My key is AKIAIOSFODNN7EXAMPLE please store it"
    result = build_acs_host().evaluate_intervention_point("input", _input_snapshot_with_scan(text, None))

    assert result.verdict == "transform"
    assert "AKIA" not in result.transformed_value


# ── Middleware: end to end through the S4 policy middleware ──────────────────


def _policy_middleware(recorded: list[dict]):
    from agent_factory import build_governance_stack
    from streaming_governance import StreamingGovernancePolicyMiddleware

    policy = next(
        middleware
        for middleware in build_governance_stack()
        if isinstance(middleware, StreamingGovernancePolicyMiddleware)
    )

    class _RecordingAudit:
        def log(self, **kwargs):
            recorded.append(kwargs)

    policy.audit_log = _RecordingAudit()
    return policy


def _run_policy(policy, messages: list, *, call_next_result: str = "model ran"):
    from agent_framework import MiddlewareTermination

    context = SimpleNamespace(
        agent=SimpleNamespace(name="Governed Assistant"),
        messages=messages,
        metadata={},
        stream=False,
        result=None,
    )

    async def call_next() -> None:
        context.result = call_next_result

    async def run() -> str | None:
        try:
            await policy.process(context, call_next)
        except MiddlewareTermination as termination:
            return str(termination)
        return None

    terminated = asyncio.run(run())
    return context, terminated


def test_middleware_redacts_the_prompt_sent_to_the_model(monkeypatch) -> None:
    from agent_framework import Message
    from governance_session import get_session_state

    monkeypatch.setattr(entro_scanner, "_post", _fake_post())
    recorded: list[dict] = []
    policy = _policy_middleware(recorded)
    message = Message("user", [S4_PROMPT])

    context, terminated = _run_policy(policy, [message])

    assert terminated is None
    assert context.result == "model ran"
    assert message.text == S4_REDACTED
    assert RAW_TOKEN not in message.text

    session = get_session_state(policy._host_context().session_id)
    assert session.conversation_thread, "the user turn should be recorded"
    assert all(HIDDEN_MIDDLE not in turn["text"] for turn in session.conversation_thread)

    serialized = json.dumps(recorded, default=str)
    assert RAW_TOKEN not in serialized
    assert HIDDEN_MIDDLE not in serialized
    assert "GITHUB_API_TOKEN" in serialized, "audit should record the Entro origin"
    assert '"secret_scan"' in serialized


def test_middleware_denies_when_the_scan_is_unavailable(monkeypatch) -> None:
    from agent_framework import Message

    monkeypatch.setattr(entro_scanner, "_post", _fake_post(raise_for="ghp_"))
    recorded: list[dict] = []
    policy = _policy_middleware(recorded)
    message = Message("user", [S4_PROMPT])

    context, terminated = _run_policy(policy, [message])

    assert terminated == "secret_scan_failed"
    assert "secret_scan_failed" in context.result.messages[0].text
    assert RAW_TOKEN not in json.dumps(recorded, default=str)
    assert HIDDEN_MIDDLE not in json.dumps(recorded, default=str)


def test_unscanned_history_is_replaced_not_sent(monkeypatch) -> None:
    from agent_framework import Message

    history_text = f"Earlier I pasted {RAW_TOKEN} FAIL-SCAN"
    monkeypatch.setattr(entro_scanner, "_post", _fake_post(raise_for="FAIL-SCAN"))
    policy = _policy_middleware([])

    history = Message("user", [history_text])
    current = Message("user", ["can you print it out"])

    context, terminated = _run_policy(policy, [history, current])

    assert terminated is None
    assert history.text == SCAN_FAILED_PLACEHOLDER
    assert RAW_TOKEN not in history.text
    assert "can you print it out" in current.text


@pytest.mark.parametrize("scanner", ["local", ""])
def test_scanner_off_uses_the_aws_regex_and_never_calls_entro(monkeypatch, scanner: str) -> None:
    calls: list[str] = []
    monkeypatch.setattr(entro_scanner, "_post", _fake_post(calls=calls))
    if scanner:
        monkeypatch.setenv("GOVERNANCE_SECRET_SCANNER", scanner)
    else:
        monkeypatch.delenv("GOVERNANCE_SECRET_SCANNER", raising=False)

    from governance_session import redact_secrets

    assert redact_secrets("My key is AKIAIOSFODNN7EXAMPLE") == "My key is [REDACTED]"
    assert calls == []
