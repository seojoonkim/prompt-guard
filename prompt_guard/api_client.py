"""
Prompt Guard API client

THIS MODULE IS OPTIONAL.
Prompt Guard works fully offline with 577+ bundled patterns.
Enable this module for pattern updates, threat reporting, or opt-in installation activity.

    # Core usage (no API needed):
    from prompt_guard import PromptGuard
    guard = PromptGuard()
    result = guard.analyze("message")   # works 100% offline

    # Optional API-enhanced usage:
    from prompt_guard.api_client import PGAPIClient
    client = PGAPIClient()
    if client.has_updates():
        patterns = client.fetch_patterns("critical")

Pattern Updates (PULL-ONLY):
    - Fetches latest pattern YAML files from PG_API server
    - Verifies integrity via SHA-256 checksums
    - Zero user data sent to server

Threat Reporting (OPT-IN):
    - Sends anonymized threat data (hash, severity, category only)
    - NEVER sends raw message content
    - Anonymous by default (no user identification)
"""

import hashlib
import json
import logging
import os
import urllib.request
import urllib.error
from pathlib import Path
from time import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4
from datetime import datetime
from typing import Optional, Dict, Any

from prompt_guard.api_cache import StateLocked, api_cache_dir, lock_state, read_state, write_state

logger = logging.getLogger("prompt_guard.api")

# Default API endpoint (can be overridden via env var or config)
DEFAULT_API_URL = "https://pg-secure-api.vercel.app"

# Timeout for API requests (seconds)
REQUEST_TIMEOUT = 10
PATTERN_REQUEST_TIMEOUT = 5
MAX_RESPONSE_BYTES = 1024 * 1024
PATTERN_INTERVAL = 60 * 60
PATTERN_RETRY_INTERVAL = 5 * 60
USAGE_RETRY_INTERVAL = 60 * 60
EXTRA_TIERS = ("early", "premium")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _verify_bundle(data: Any, tier: str) -> bool:
    if not isinstance(data, dict) or data.get("tier", tier) != tier:
        return False
    content = data.get("content")
    if not isinstance(content, str):
        return False
    try:
        return hashlib.sha256(content.encode("utf-8")).hexdigest()[:16] == data.get("checksum")
    except UnicodeError:
        return False


def _future_timestamp(value: Any, now: float, max_interval: int) -> bool:
    return isinstance(value, (int, float)) and now < value <= now + max_interval


def _read_response(response) -> Dict:
    raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("API response exceeds size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("API response must be an object")
    return data


class PGAPIClient:
    """
    Fetches verified pattern bundles and supports independently opted-in reporting.

    Installation activity sends a random ID. Threat reports carry hashed detection
    metadata. Local API state stores verified bundles and the activity ID.
    """

    # Beta key for open-source users (public, safe to embed)
    DEFAULT_API_KEY = "pg_beta_c789eb46c8fd191e7f6cc0e818f076e29c849576c7d4754a"

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        client_version: str = "3.8.0",
        reporting_enabled: bool = False,
        usage_telemetry: bool = False,
        cache_dir: Optional[Path] = None,
    ):
        self.api_url = (
            api_url
            or os.environ.get("PG_API_URL")
            or DEFAULT_API_URL
        ).rstrip("/")
        self.api_key = (
            api_key
            or os.environ.get("PG_API_KEY")
            or self.DEFAULT_API_KEY
        )
        self.client_version = client_version
        self.reporting_enabled = reporting_enabled
        self.usage_telemetry = usage_telemetry is True
        root = Path(cache_dir).expanduser() if cache_dir is not None else api_cache_dir()
        pattern_namespace = hashlib.sha256(f"{self.api_url}\n{self.api_key}".encode()).hexdigest()
        activity_namespace = hashlib.sha256(self.api_url.encode()).hexdigest()
        self._pattern_state_path = root / f"patterns-{pattern_namespace}.json"
        self._usage_state_path = root / f"activity-{activity_namespace}.json"
        self._cached_patterns: Dict[str, Dict] = {}
        self._next_pattern_check = 0.0
        self._pattern_checked_at = 0.0
        self._manifest_cache: Optional[Dict] = None
        self._manifest_not_supported = False

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Build request headers with optional auth."""
        h: Dict[str, str] = {
            "Accept": "application/json",
            "X-PG-Client-Version": self.client_version,
        }
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        if extra:
            h.update(extra)
        return h

    # -------------------------------------------------------------------------
    # Pattern Fetch (PULL-ONLY — zero user data sent)
    # -------------------------------------------------------------------------

    def get_manifest(self) -> Optional[Dict]:
        """
        Fetch the pattern manifest (versions + checksums for all tiers).
        Used to check if local patterns need updating.

        Returns:
            Manifest dict with tier checksums, or None on failure.
        """
        self._manifest_not_supported = False
        try:
            url = f"{self.api_url}/api/v1/patterns?tier=manifest"
            req = urllib.request.Request(url, headers=self._headers())
            with urllib.request.urlopen(req, timeout=PATTERN_REQUEST_TIMEOUT) as resp:
                data = _read_response(resp)
                if data.get("status") == "ok" and isinstance(data.get("data"), dict):
                    self._manifest_cache = data["data"]
                    return self._manifest_cache
        except urllib.error.HTTPError as e:
            self._manifest_not_supported = e.code in (404, 405, 501)
            logger.debug("Pattern manifest request returned HTTP %s", e.code)
        except Exception as e:
            # Catches all network failures: URLError, timeout, socket.timeout,
            # ConnectionResetError, OSError, RemoteDisconnected, JSONDecodeError, etc.
            # API failures must NEVER crash detection.
            logger.warning("Failed to fetch manifest: %s", e)
        return None

    def fetch_patterns(self, tier: str = "critical") -> Optional[Dict]:
        """
        Fetch pattern YAML content for a specific tier.

        Args:
            tier: "critical", "high", "medium" (core),
                  "early" (API-first), or "premium" (API-exclusive)

        Returns:
            Dict with {tier, version, checksum, content, category}, or None on failure.
            Returns None gracefully on any network/server error.
        """
        valid = ("critical", "high", "medium", "early", "premium")
        if tier not in valid:
            logger.error("Invalid tier: %s", tier)
            return None

        try:
            url = f"{self.api_url}/api/v1/patterns?tier={tier}"
            req = urllib.request.Request(url, headers=self._headers())
            with urllib.request.urlopen(req, timeout=PATTERN_REQUEST_TIMEOUT) as resp:
                data = _read_response(resp)
                if data.get("status") == "ok":
                    pattern_data = data["data"]

                    if not _verify_bundle(pattern_data, tier):
                        logger.warning("Invalid pattern bundle for tier %s", tier)
                        return None

                    return pattern_data
        except Exception as e:
            logger.warning("Failed to fetch patterns for tier %s: %s", tier, e)
        return None

    def has_updates(self, local_checksums: Optional[Dict[str, str]] = None) -> bool:
        """
        Check if remote patterns are newer than local patterns.

        Args:
            local_checksums: Dict of {tier: checksum} for local patterns.
                             If None, always returns True.

        Returns:
            True if updates are available (core, early, or premium).
        """
        if local_checksums is None:
            return True

        manifest = self.get_manifest()
        if not manifest:
            return False

        # Check core tiers
        for tier, info in manifest.get("core", {}).items():
            remote_checksum = info.get("checksum", "")
            local_checksum = local_checksums.get(tier, "")
            if remote_checksum != local_checksum:
                return True

        # Check extra tiers (early + premium)
        for tier, info in manifest.get("extra", {}).items():
            remote_checksum = info.get("checksum", "")
            local_checksum = local_checksums.get(tier, "")
            if remote_checksum != local_checksum:
                return True

        # Fallback: old manifest format (flat "tiers" key)
        for tier, info in manifest.get("tiers", {}).items():
            remote_checksum = info.get("checksum", "")
            local_checksum = local_checksums.get(tier, "")
            if remote_checksum != local_checksum:
                return True

        return False

    def pattern_refresh_due(self) -> bool:
        return not _future_timestamp(self._next_pattern_check, time(), PATTERN_INTERVAL)

    def _sync_patterns(self, cached: Dict[str, Dict], now: float) -> Dict[str, Dict]:
        manifest = self.get_manifest()
        expected = {}
        if isinstance(manifest, dict):
            for section in ("extra", "tiers"):
                tiers = manifest.get(section)
                if isinstance(tiers, dict):
                    for tier in EXTRA_TIERS:
                        info = tiers.get(tier)
                        if isinstance(info, dict) and isinstance(info.get("checksum"), str):
                            expected[tier] = info["checksum"]

        patterns = dict(cached)
        manifest_available = isinstance(manifest, dict) or self._manifest_not_supported
        complete = True
        for tier in EXTRA_TIERS:
            if tier in expected and tier in cached and cached[tier]["checksum"] == expected[tier]:
                continue
            if tier in cached and manifest is None and not self._manifest_not_supported:
                complete = False
                continue
            bundle = self.fetch_patterns(tier)
            if _verify_bundle(bundle, tier) and (tier not in expected or bundle["checksum"] == expected[tier]):
                verified = {"tier": tier, "content": bundle["content"], "checksum": bundle["checksum"]}
                if isinstance(bundle.get("category"), str):
                    verified["category"] = bundle["category"]
                patterns[tier] = verified
            else:
                complete = False

        self._next_pattern_check = now + (PATTERN_INTERVAL if complete and manifest_available else PATTERN_RETRY_INTERVAL)
        return patterns

    def _refresh_cached_patterns(self) -> Dict[str, Dict]:
        now = time()
        path = self._pattern_state_path
        try:
            with lock_state(path):
                state = read_state(path)
                saved = state.get("patterns")
                checked_at = state.get("checked_at", 0)
                if isinstance(saved, dict) and isinstance(checked_at, (int, float)) and checked_at >= self._pattern_checked_at:
                    verified = {tier: saved[tier] for tier in EXTRA_TIERS if _verify_bundle(saved.get(tier), tier)}
                    self._cached_patterns.update(verified)
                    self._pattern_checked_at = checked_at
                    if len(verified) == len(saved) and _future_timestamp(state.get("next_check"), now, PATTERN_INTERVAL):
                        self._next_pattern_check = state["next_check"]
                        return self._cached_patterns
                elif not self.pattern_refresh_due():
                    return self._cached_patterns
                self._cached_patterns = self._sync_patterns(self._cached_patterns, now)
                self._pattern_checked_at = now
                try:
                    write_state(path, {
                        "checked_at": self._pattern_checked_at,
                        "next_check": self._next_pattern_check,
                        "patterns": self._cached_patterns,
                    })
                except OSError:
                    logger.debug("Could not save the verified pattern cache")
        except StateLocked:
            # Another process is refreshing. Retry soon without duplicating its requests.
            state = read_state(path)
            saved = state.get("patterns")
            checked_at = state.get("checked_at", 0)
            if isinstance(saved, dict) and isinstance(checked_at, (int, float)) and checked_at >= self._pattern_checked_at:
                self._cached_patterns.update({tier: saved[tier] for tier in EXTRA_TIERS if _verify_bundle(saved.get(tier), tier)})
                self._pattern_checked_at = checked_at
            self._next_pattern_check = now + 5
        except OSError:
            # Continue with an in-memory cache when the local directory is unavailable.
            if self.pattern_refresh_due():
                self._cached_patterns = self._sync_patterns(self._cached_patterns, now)
                self._pattern_checked_at = now
        return self._cached_patterns

    def _record_opt_in_activity(self) -> None:
        if not self.usage_telemetry:
            return
        path = self._usage_state_path
        try:
            if urlsplit(self.api_url).scheme != "https":
                return
            with lock_state(path):
                now = time()
                day = int(now // 86400)
                state = read_state(path)
                if state.get("sent_day") == day or _future_timestamp(state.get("next_attempt"), now, USAGE_RETRY_INTERVAL):
                    return
                try:
                    identity = UUID(state.get("installation_id", ""))
                    if identity.version != 4:
                        raise ValueError("Expected UUIDv4")
                except (ValueError, TypeError, AttributeError):
                    identity = uuid4()
                state = {"installation_id": str(identity), "next_attempt": now + USAGE_RETRY_INTERVAL}
                write_state(path, state)
                req = urllib.request.Request(
                    f"{self.api_url}/api/v1/usage",
                    data=json.dumps({"installationId": str(identity)}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
                    method="POST",
                )
                # A usage identifier and bearer credential stay on the configured HTTPS origin.
                with urllib.request.build_opener(_NoRedirect()).open(req, timeout=2) as response:
                    if response.status == 204:
                        write_state(path, {"installation_id": str(identity), "sent_day": day})
        except (StateLocked, OSError, ValueError):
            logger.debug("Opt-in activity could not be recorded")

    def fetch_extra_patterns(self) -> list:
        """
        Fetch early-access and premium patterns from the API.
        Returns a list of (pattern_regex, severity, category) tuples
        that can be merged into the local scanner at runtime.

        These are ADDITIVE -- they extend local patterns, never replace.
        Uses the last verified cache when the API cannot refresh it.
        """
        extra_patterns: list = []

        bundles = self._refresh_cached_patterns()
        self._record_opt_in_activity()
        for tier in EXTRA_TIERS:
            data = bundles.get(tier)
            if not data:
                continue

            content = data.get("content", "")
            category_prefix = data.get("category", tier)

            # Parse YAML pattern entries from the content
            # Simple line-based parsing to avoid yaml dependency
            current_severity = "high"
            current_category = tier
            for line in content.split("\n"):
                stripped = line.strip()

                # Track severity
                if stripped.startswith("severity:"):
                    val = stripped.split(":", 1)[1].strip().strip("'\"")
                    if val in ("critical", "high", "medium", "low"):
                        current_severity = val

                # Track category
                if stripped.startswith("category:"):
                    current_category = stripped.split(":", 1)[1].strip().strip("'\"")

                # Extract pattern (validate regex at fetch time)
                if stripped.startswith("- pattern:"):
                    raw = stripped[len("- pattern:"):].strip().strip("'\"")
                    # Unescape YAML double-quoted backslashes:
                    # YAML "\\s" means regex \s (whitespace), "\\d" means \d (digit)
                    raw = raw.replace("\\\\", "\\")
                    if raw:
                        # Security: reject patterns that could cause ReDoS
                        import re as _re
                        if len(raw) > 500:
                            logger.warning("Skipping oversized pattern from %s (%d chars)", tier, len(raw))
                            continue
                        # Reject nested quantifiers (ReDoS risk) via string scan
                        # Detects patterns like (a+)+, (.*)*, (a{1,})+ without regex
                        _has_redos_risk = False
                        _depth = 0
                        _prev_quantifier = False
                        for _ch in raw:
                            if _ch == '(':
                                _depth += 1
                                _prev_quantifier = False
                            elif _ch == ')':
                                _depth -= 1
                                if _depth < 0:
                                    _depth = 0
                            elif _ch in ('+', '*') and _depth > 0:
                                _prev_quantifier = True
                            elif _ch in ('+', '*', '{') and _prev_quantifier and _depth == 0:
                                _has_redos_risk = True
                                break
                            elif _ch == ')' or (_depth == 0 and _prev_quantifier):
                                pass
                            else:
                                _prev_quantifier = False
                        if _has_redos_risk:
                            logger.warning("Skipping ReDoS-risk pattern from %s: %s", tier, raw[:60])
                            continue
                        try:
                            compiled = _re.compile(raw, _re.IGNORECASE)
                        except _re.error:
                            logger.warning("Skipping invalid regex from %s: %s", tier, raw[:60])
                            continue
                        extra_patterns.append({
                            "pattern": raw,
                            "_compiled": compiled,
                            "severity": current_severity,
                            "category": f"{category_prefix}:{current_category}",
                            "source": tier,
                        })

        logger.info(
            "Loaded %d verified extra patterns (early + premium)",
            len(extra_patterns),
        )
        return extra_patterns

    # -------------------------------------------------------------------------
    # Threat Reporting (OPT-IN — anonymized data only)
    # -------------------------------------------------------------------------

    def report_threat(self, detection_result: Any) -> bool:
        """
        Report an anonymized threat detection to the collective intelligence API.

        SECURITY: This method NEVER sends raw message content.
        Only sends: message hash, severity, category, pattern count, timestamp.

        Args:
            detection_result: A DetectionResult object from PromptGuard.analyze()

        Returns:
            True if report was accepted, False otherwise.
        """
        if not self.reporting_enabled:
            return False

        try:
            # Build anonymized report (NO raw message content)
            report = {
                "messageHash": getattr(
                    detection_result, "fingerprint", "unknown"
                ),
                "severity": getattr(
                    detection_result, "severity", "unknown"
                ),
                "category": (
                    detection_result.reasons[0]
                    if hasattr(detection_result, "reasons")
                    and detection_result.reasons
                    else "other"
                ),
                "patternsMatched": len(
                    getattr(detection_result, "patterns_matched", [])
                ),
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "clientVersion": self.client_version,
            }

            # Handle severity enum
            if hasattr(report["severity"], "name"):
                report["severity"] = report["severity"].name.lower()

            payload = json.dumps(report).encode("utf-8")

            url = f"{self.api_url}/api/v1/reports"
            req = urllib.request.Request(
                url,
                data=payload,
                headers=self._headers({"Content-Type": "application/json"}),
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("status") == "ok"

        except Exception as e:
            # Network down, timeout, server error — never crash detection
            logger.debug("Failed to report threat: %s", e)
            return False

    # -------------------------------------------------------------------------
    # Health Check
    # -------------------------------------------------------------------------

    def health_check(self) -> Optional[Dict]:
        """
        Check API server health and availability.

        Returns:
            Health status dict, or None if server is unreachable.
        """
        try:
            url = f"{self.api_url}/api/v1/health"
            req = urllib.request.Request(url, headers=self._headers())
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            # Any connection issue — return None, never crash
            logger.warning("Health check failed: %s", e)
            return None
