"""Secret detection through the Entro API (scenario S4-scan-api).

Entro decides what counts as a secret, so no regex lists the secret types here.
Entro returns each finding as a *masked* value (first and last characters kept,
the middle replaced by ``*``) and no offsets. To redact, this module finds each
finding in the prompt by its visible prefix, its visible suffix and the number
of hidden characters. A finding that cannot be located fails closed.

Failure handling (all fail closed, the prompt is not sent to the model):
- the API key is missing, the request fails, times out, or the response is not understood -> status ``error``
- a finding cannot be located in the text -> status ``unlocated``

Enabled with ``GOVERNANCE_SECRET_SCANNER=entro``. Nothing here runs otherwise.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable

SCANNER_ENV = "GOVERNANCE_SECRET_SCANNER"
ENTRO_URL = "https://eval-api.entro.security/v2/scan"
ENTRO_QUERY = {"generic": "false", "redact": "true", "aiClassification": "false", "aiInsights": "false"}

# Shortest visible prefix + suffix we accept as an anchor. Shorter anchors could match ordinary text.
MIN_ANCHOR_CHARS = 8
CACHE_SIZE = 256

STATUS_OK = "ok"
STATUS_ERROR = "error"
STATUS_UNLOCATED = "unlocated"
SCAN_FAILED_REASON = "secret_scan_failed"
SCAN_FAILED_PLACEHOLDER = "[REDACTED: secret scan failed]"
NOT_SCANNED_PLACEHOLDER = "[REDACTED: not scanned]"


def entro_enabled() -> bool:
    return os.getenv(SCANNER_ENV, "local").strip().lower() == "entro"


@dataclass(frozen=True)
class Finding:
    origin: str
    masked: str
    line: int | None
    is_valid: bool | None


@dataclass(frozen=True)
class ScanOutcome:
    status: str
    redacted: str
    findings: tuple[Finding, ...] = ()
    unlocated: int = 0
    error: str = ""

    def summary(self) -> dict[str, Any]:
        """Audit-safe view: origins and counts, never the secret or its masked value."""
        return {
            "engine": "entro",
            "status": self.status,
            "finding_count": len(self.findings),
            "origins": sorted({f.origin for f in self.findings}),
            "unlocated": self.unlocated,
            "error": self.error,
        }

    def as_snapshot(self) -> dict[str, Any]:
        """What the Rego `input` rules read (see the S4-scan-api block in governed-assistant.rego)."""
        return {**self.summary(), "redacted": self.redacted}


# ── Transport ────────────────────────────────────────────────────────────────


def _post_scan(text: str, api_key: str, timeout: float) -> dict[str, Any]:
    """POST the text to Entro. Tests replace this function; no network is needed for them."""
    query = urllib.parse.urlencode(ENTRO_QUERY)
    request = urllib.request.Request(
        f"{ENTRO_URL}?{query}",
        data=json.dumps({"data": text}).encode("utf-8"),
        headers={
            "accept": "application/json",
            "Authorization": api_key,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


_post: Callable[[str, str, float], dict[str, Any]] = _post_scan


# ── Response parsing ─────────────────────────────────────────────────────────


def parse_findings(payload: Any) -> list[Finding]:
    """Read the `results` list. Raises ValueError on any shape it does not recognise."""
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("response has no results list")
    findings: list[Finding] = []
    for item in payload["results"]:
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            raise ValueError("result item has no masked value")
        line = item.get("line")
        findings.append(
            Finding(
                origin=str(item.get("origin") or "UNKNOWN"),
                masked=item["value"],
                line=line if isinstance(line, int) else None,
                is_valid=item.get("is_valid") if isinstance(item.get("is_valid"), bool) else None,
            )
        )
    total = payload.get("totalCount")
    if isinstance(total, int) and total != len(findings):
        # Paginated or partial results: we cannot see every secret, so refuse to send the text.
        raise ValueError(f"totalCount {total} does not match {len(findings)} returned results")
    return findings


# ── Locating findings in the prompt ──────────────────────────────────────────


def locate_pattern(masked: str) -> re.Pattern[str] | None:
    """Build a pattern for one masked value, or None when it cannot anchor a match.

    ``prefix***...***suffix`` becomes ``prefix\\S{n}suffix`` where n is the number of
    stars. A value with no stars is the whole secret and is matched literally.
    """
    if "*" not in masked:
        return re.compile(re.escape(masked)) if len(masked) >= MIN_ANCHOR_CHARS else None
    parts = re.fullmatch(r"([^*]*)(\*+)([^*]*)", masked)
    if parts is None:
        return None
    prefix, stars, suffix = parts.group(1), parts.group(2), parts.group(3)
    if len(prefix) + len(suffix) < MIN_ANCHOR_CHARS:
        return None
    return re.compile(f"{re.escape(prefix)}\\S{{{len(stars)}}}{re.escape(suffix)}")


def redact_text(text: str, findings: list[Finding], *, replace_with: str) -> tuple[str, int]:
    """Replace every located finding. Returns (redacted text, number of findings not found)."""
    redacted = text
    unlocated = 0
    for finding in findings:
        pattern = locate_pattern(finding.masked)
        if pattern is None:
            unlocated += 1
            continue
        if replace_with == "label":
            replacement = f"[REDACTED:{finding.origin}]"
        else:
            replacement = finding.masked
        redacted, hits = pattern.subn(lambda _match, value=replacement: value, redacted)
        if hits == 0:
            unlocated += 1
    return redacted, unlocated


# ── Cache ────────────────────────────────────────────────────────────────────

_cache: OrderedDict[str, ScanOutcome] = OrderedDict()
_cache_lock = threading.Lock()


def _key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _cache_get(text: str) -> ScanOutcome | None:
    key = _key(text)
    with _cache_lock:
        outcome = _cache.get(key)
        if outcome is not None:
            _cache.move_to_end(key)
        return outcome


def _cache_put(text: str, outcome: ScanOutcome) -> None:
    key = _key(text)
    with _cache_lock:
        _cache[key] = outcome
        _cache.move_to_end(key)
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)


def reset_cache() -> None:
    with _cache_lock:
        _cache.clear()


# ── Public API ───────────────────────────────────────────────────────────────


def scan_text(text: str) -> ScanOutcome:
    """Scan one piece of text. Blocking: call it from a worker thread inside async code."""
    if not text:
        return ScanOutcome(status=STATUS_OK, redacted="")
    cached = _cache_get(text)
    if cached is not None:
        return cached

    api_key = os.getenv("ENTRO_API_KEY", "").strip()
    if not api_key:
        return ScanOutcome(status=STATUS_ERROR, redacted="", error="ENTRO_API_KEY is not set")

    timeout = _timeout_seconds()
    try:
        findings = parse_findings(_post(text, api_key, timeout))
    except Exception as exc:  # network, HTTP, JSON, or an unexpected response shape
        # Not cached: the next request tries the API again.
        return ScanOutcome(status=STATUS_ERROR, redacted="", error=f"{type(exc).__name__}: {exc}")

    replace_with = os.getenv("ENTRO_REPLACE_WITH", "masked").strip().lower()
    redacted, unlocated = redact_text(text, findings, replace_with=replace_with)
    if unlocated:
        outcome = ScanOutcome(
            status=STATUS_UNLOCATED,
            redacted="",
            findings=tuple(findings),
            unlocated=unlocated,
            error=f"{unlocated} finding(s) could not be located in the text",
        )
    else:
        outcome = ScanOutcome(status=STATUS_OK, redacted=redacted, findings=tuple(findings))
        # The redacted text maps to itself, so storing it again later does not re-scan it.
        _cache_put(redacted, outcome)
    _cache_put(text, outcome)
    return outcome


def scan_summary(text: str) -> dict[str, Any] | None:
    """Audit summary for text already scanned in this process, or None when unknown."""
    outcome = _cache_get(text)
    return None if outcome is None else outcome.summary()


def redacted_for_storage(text: str) -> str:
    """The version of text that may be kept in session memory or audit.

    Only text that was scanned (or is already redacted) is returned as-is. Anything
    else gets a placeholder, so raw text is never stored because a scan was skipped.
    """
    outcome = _cache_get(text)
    if outcome is None:
        return NOT_SCANNED_PLACEHOLDER
    if outcome.status == STATUS_OK:
        return outcome.redacted
    return SCAN_FAILED_PLACEHOLDER


def _timeout_seconds() -> float:
    raw = os.getenv("ENTRO_TIMEOUT_SECONDS", "10").strip()
    try:
        value = float(raw)
    except ValueError:
        return 10.0
    return value if value > 0 else 10.0
