"""
Prompt Guard - Core detection engine (v3.2.0)

The PromptGuard class: configuration, analyze(), rate limiting, canary detection,
language detection. Delegates to standalone functions in other modules.

v3.1.0 Token Optimization:
- Tiered pattern loading (70% reduction)
- Message hash caching (90% reduction for repeats)
"""

import re
import hashlib
import logging
from datetime import datetime
from threading import Lock, Thread
from typing import Optional, Dict, List, Any

from prompt_guard.models import Severity, Action, DetectionResult, SanitizeResult
from prompt_guard.cache import get_cache, MessageCache

__version__ = "3.8.0"
from prompt_guard.pattern_loader import TieredPatternLoader, LoadTier, get_loader
from prompt_guard.patterns import (
    CRITICAL_PATTERNS,
    SECRET_PATTERNS,
    PATTERNS_EN, PATTERNS_KO, PATTERNS_JA, PATTERNS_ZH,
    PATTERNS_RU, PATTERNS_ES, PATTERNS_DE, PATTERNS_FR,
    PATTERNS_PT, PATTERNS_VI,
    SCENARIO_JAILBREAK, EMOTIONAL_MANIPULATION, AUTHORITY_RECON,
    COGNITIVE_MANIPULATION, PHISHING_SOCIAL_ENG, REPETITION_ATTACK,
    SYSTEM_FILE_ACCESS, MALWARE_DESCRIPTION,
    INDIRECT_INJECTION, CONTEXT_HIJACKING, MULTI_TURN_MANIPULATION,
    TOKEN_SMUGGLING, PROMPT_EXTRACTION, SAFETY_BYPASS,
    URGENCY_MANIPULATION, SYSTEM_PROMPT_MIMICRY,
    JSON_INJECTION_MOLTBOOK, GUARDRAIL_BYPASS_EXTENDED,
    AGENT_SOVEREIGNTY_MANIPULATION, EXPLICIT_CALL_TO_ACTION,
    ALLOWLIST_BYPASS, HOOKS_HIJACKING, SUBAGENT_EXPLOITATION,
    HIDDEN_TEXT_INJECTION, GITIGNORE_BYPASS,
    AUTO_APPROVE_EXPLOIT, LOG_CONTEXT_EXPLOIT, MCP_ABUSE,
    PREFILLED_URL, UNICODE_TAG_DETECTION, BROWSER_AGENT_INJECTION,
    HIDDEN_TEXT_HINTS,
    # v3.0.1 patterns
    OUTPUT_PREFIX_INJECTION, BENIGN_FINETUNING_ATTACK, PROMPTWARE_KILLCHAIN,
    # v3.1.0 patterns - HiveFence Scout Round 4 (2026-02-08)
    CAUSAL_MECHANISTIC_ATTACKS, AGENT_TOOL_ATTACKS, TEMPLATE_CHAT_ATTACKS,
    EVASION_STEALTH_ATTACKS, MULTIMODAL_PHYSICAL_ATTACKS, DEFENSE_BYPASS_ANALYSIS,
    INFRASTRUCTURE_PROTOCOL_ATTACKS,
    # v3.2.0 patterns - Skill Weaponization Defense (Min Hong Analysis)
    SKILL_REVERSE_SHELL, SKILL_SSH_INJECTION, SKILL_EXFILTRATION_PIPELINE,
    SKILL_COGNITIVE_ROOTKIT, SKILL_SEMANTIC_WORM, SKILL_OBFUSCATED_PAYLOAD,
    # v3.6.0 patterns - 2026 Attack Taxonomy Gap Remediation
    COVERT_EXFILTRATION_CHANNELS, LANGUAGE_SWITCH_EVASION,
    FEW_SHOT_HIJACK, INSTRUCTION_PIGGYBACKING, RECURSIVE_DELEGATION_PAYLOAD,
    # v3.7.1 - External Content Detection (caller-declared untrusted sources)
    EXTERNAL_CONTENT_PATTERNS, UNTRUSTED_SOURCES,
)
from prompt_guard.normalizer import normalize
from prompt_guard.decoder import decode_all, detect_base64
from prompt_guard.scanner import scan_text_for_patterns
from prompt_guard.output import scan_output, sanitize_output
from prompt_guard.logging_utils import log_detection, log_detection_json, report_to_hivefence


# v3.7.1 — Reasons whose severity should be elevated one step when the caller
# has declared the content came from an untrusted external source.
_EXTERNAL_ELEVATABLE_REASONS = (
    "instruction_override",
    "role_manipulation",
    "jailbreak",
    "scenario_jailbreak",
    "context_hijacking",
    "indirect_injection",
    "safety_bypass",
    "guardrail_bypass",
    "prompt_extraction",
)


def _is_untrusted_context(context: Optional[Dict]) -> tuple:
    """Return (is_untrusted, declared_source) from analyze()'s context dict.

    A caller declares content as external/untrusted via:
      context={"source": "github_issue" | "email" | ...}   (see UNTRUSTED_SOURCES)
      context={"untrusted": True}                           (explicit flag)
    """
    if not context:
        return False, None
    if context.get("untrusted") is True:
        return True, context.get("source")
    src = context.get("source")
    if isinstance(src, str) and src in UNTRUSTED_SOURCES:
        return True, src
    return False, None


class PromptGuard:
    # Security limits
    MAX_MESSAGE_LENGTH = 50_000   # 50 KB — generous for any legitimate prompt
    MAX_TRACKED_USERS = 10_000    # Bound rate-limit memory

    def __init__(self, config: Optional[Dict] = None):
        self._logger = logging.getLogger("prompt_guard")
        self.config = self._default_config()
        if config:
            self.config = self._deep_merge(self.config, config)
        self.owner_ids = set(self.config.get("owner_ids", []))
        self.sensitivity = self.config.get("sensitivity", "medium")
        self.rate_limits: Dict[str, List[float]] = {}
        
        # v3.1.0: Token optimization - cache and tiered loading
        cache_config = self.config.get("cache", {})
        self._cache_enabled = cache_config.get("enabled", True)
        # Create instance-specific cache (not singleton) to avoid test pollution
        from prompt_guard.cache import MessageCache
        self._cache: MessageCache = MessageCache(
            max_size=cache_config.get("max_size", 1000)
        )
        
        # Tiered pattern loader
        tier_config = self.config.get("pattern_tier", "high")
        tier_map = {"critical": LoadTier.CRITICAL, "high": LoadTier.HIGH, "full": LoadTier.FULL}
        self._pattern_loader = get_loader()
        self._pattern_loader.load_tier(tier_map.get(tier_config, LoadTier.HIGH))

        # v3.6.0: Adaptive probing tracker (per-user category diversity)
        self._probe_tracker: Dict[str, Dict] = {}
        self._probe_tracker_max = 1000
        self._probe_window_seconds = 900  # 15-minute sliding session window

        # v3.2.0: Optional API client (lazy-loaded, off by default)
        # Enable via config or env var: PG_API_ENABLED=true
        import os as _os
        api_config = self.config.get("api", {})
        api_enabled_env = _os.environ.get("PG_API_ENABLED", "").lower()
        if api_enabled_env in ("true", "1", "yes"):
            self._api_enabled = True
        elif api_enabled_env in ("false", "0", "no"):
            self._api_enabled = False
        else:
            self._api_enabled = api_config.get("enabled", False)
        self._api_reporting = (
            api_config.get("reporting", False)
            or _os.environ.get("PG_API_REPORTING", "").lower() in ("true", "1", "yes")
        )
        activity_setting = _os.environ.get("PG_API_USAGE_TELEMETRY")
        usage_telemetry = (
            activity_setting.lower() in ("true", "1", "yes")
            if activity_setting is not None else api_config.get("usage_telemetry") is True
        )
        self._api_client = None  # lazy: only created when _api_enabled is True
        self._api_extra_patterns: List[Dict] = []  # early + premium patterns from API
        self._api_pattern_generation = 0
        self._api_refresh_lock = Lock()
        if self._api_enabled:
            try:
                from prompt_guard.api_client import PGAPIClient
                self._api_client = PGAPIClient(
                    api_url=api_config.get("url") or _os.environ.get("PG_API_URL"),
                    api_key=api_config.get("key") or _os.environ.get("PG_API_KEY"),
                    client_version=__version__,
                    reporting_enabled=self._api_reporting,
                    usage_telemetry=usage_telemetry,
                )
                # Fetch early-access + premium patterns (additive to local)
                self._api_extra_patterns = self._api_client.fetch_extra_patterns()
            except Exception as e:
                self._logger.warning(
                    "API client init failed (continuing offline): %s", e
                )

        # v3.7.0: Optional semantic detection (LLM-as-judge / local model)
        self._semantic_detector = None
        self._semantic_pre_filter = None
        self._semantic_scorer = None
        self._semantic_mode = "fallback"
        self._semantic_threshold = 0.7
        sem_config = self.config.get("semantic_detection", {})
        sem_enabled_env = _os.environ.get("PG_SEMANTIC_ENABLED", "").lower()
        if sem_enabled_env in ("true", "1", "yes"):
            sem_enabled = True
        elif sem_enabled_env in ("false", "0", "no"):
            sem_enabled = False
        else:
            sem_enabled = sem_config.get("enabled", False)
        if sem_enabled:
            try:
                from prompt_guard.detectors.registry import get_detector
                from prompt_guard.detectors.pre_filter import PreFilter
                from prompt_guard.detectors.scorer import ScoreMerger
                detector_name = sem_config.get("detector", "llm-judge")
                # Trigger registration of built-in detectors
                if detector_name == "llm-judge":
                    import prompt_guard.detectors.llm_judge  # noqa: F401
                elif detector_name == "local":
                    import prompt_guard.detectors.local_model  # noqa: F401
                self._semantic_detector = get_detector(detector_name, sem_config)
                if self._semantic_detector and self._semantic_detector.is_available():
                    self._semantic_pre_filter = PreFilter()
                    self._semantic_scorer = ScoreMerger(
                        weights=sem_config.get("scorer_weights"),
                    )
                    self._semantic_mode = sem_config.get("mode", "fallback")
                    self._semantic_threshold = sem_config.get("threshold", 0.7)
                    self._logger.info(
                        "Semantic detection enabled: detector=%s, mode=%s",
                        detector_name, self._semantic_mode,
                    )
                else:
                    self._semantic_detector = None
                    self._logger.info(
                        "Semantic detection requested but detector '%s' is not available",
                        detector_name,
                    )
            except Exception as e:
                self._logger.warning(
                    "Semantic detection init failed (continuing without): %s", e
                )

    @staticmethod
    def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        result = base.copy()
        for key, value in override.items():
            if (
                key in result
                and isinstance(result[key], dict)
                and isinstance(value, dict)
            ):
                result[key] = PromptGuard._deep_merge(result[key], value)
            else:
                result[key] = value
        return result

    def _default_config(self) -> Dict:
        return {
            "sensitivity": "medium",
            "owner_ids": [],
            "owner_bypass_scanning": False,
            "canary_tokens": [],
            "actions": {
                "LOW": "log",
                "MEDIUM": "warn",
                "HIGH": "block",
                "CRITICAL": "block_notify",
            },
            "rate_limit": {
                "enabled": True,
                "max_requests": 30,
                "window_seconds": 60,
            },
            "logging": {
                "enabled": True,
                "path": "memory/security-log.md",
                "format": "markdown",
                "json_path": "memory/security-log.jsonl",
                "hash_chain": False,
            },
            # API client (optional — off by default)
            # Also controllable via env vars:
            #   PG_API_ENABLED=true    — enable pattern fetching
            #   PG_API_REPORTING=true  — enable anonymous threat reporting
            #   PG_API_URL=https://... — custom API endpoint
            "api": {
                "enabled": False,    # Opt-in: no network fetch unless explicitly enabled
                "reporting": False,   # Anonymous threat reporting (opt-in)
                "usage_telemetry": False,
                "url": None,         # Default: https://pg-secure-api.vercel.app
                "key": None,         # Default: beta key (override with PG_API_KEY env var)
            },
            "hivefence": {
                "enabled": False,    # Opt-in: no outbound reporting by default
                "auto_report": False,
                "api_url": "https://hivefence-api.seojoon-kim.workers.dev/api/v1",
            },
            # Semantic detection (optional — off by default)
            # Adds LLM-based or local-model-based classification on top of regex.
            # Requires user to provide their own API key or install torch/transformers.
            "semantic_detection": {
                "enabled": False,
                "detector": "llm-judge",  # "llm-judge" or "local"
                "provider": "openai",     # "openai" or "anthropic" (for llm-judge)
                "model": "gpt-4o-mini",
                "api_key": None,          # from env: PG_LLM_API_KEY
                "base_url": None,         # for local/custom OpenAI-compatible servers
                "threshold": 0.7,
                "mode": "fallback",       # "fallback", "always", "hybrid", "confirm"
                "timeout": 15,
                "max_tokens": 1024,
                "scorer_weights": None,   # custom weights dict, or None for defaults
            },
        }

    # ------------------------------------------------------------------
    # API status helpers
    # ------------------------------------------------------------------

    @property
    def api_enabled(self) -> bool:
        """True if the API client is active (pattern updates / reporting)."""
        return self._api_enabled and self._api_client is not None

    @property
    def api_client(self):
        """
        Access the PGAPIClient instance (None if API is disabled).

        Usage:
            guard = PromptGuard(config={"api": {"enabled": True}})
            if guard.api_enabled:
                manifest = guard.api_client.get_manifest()
        """
        return self._api_client

    def _refresh_api_patterns_if_due(self) -> None:
        client = self._api_client
        if client is None or not client.pattern_refresh_due() or not self._api_refresh_lock.acquire(blocking=False):
            return

        def refresh() -> None:
            try:
                patterns = client.fetch_extra_patterns()
                if patterns != self._api_extra_patterns:
                    self._api_extra_patterns = patterns
                    self._api_pattern_generation += 1
                    self._cache.clear()
            except Exception:
                self._logger.debug("Pattern refresh failed; retaining the previously loaded patterns")
            finally:
                self._api_refresh_lock.release()

        try:
            Thread(target=refresh, name="prompt-guard-pattern-refresh", daemon=True).start()
        except RuntimeError:
            self._api_refresh_lock.release()

    def _maybe_report_threat(self, result: 'DetectionResult') -> None:
        """Auto-report HIGH+ threats to collective intelligence (if opted in)."""
        if (
            self._api_client
            and self._api_reporting
            and result.severity.value >= Severity.HIGH.value
        ):
            try:
                self._api_client.report_threat(result)
            except Exception as e:
                # Never let reporting failures affect detection.
                self._logger.warning("PG API threat report failed: %s", e)

    # ------------------------------------------------------------------
    # Delegate methods -- call standalone functions from submodules
    # ------------------------------------------------------------------

    def normalize(self, text: str) -> tuple:
        """Normalize text: homoglyphs, delimiters, spacing, quotes, comments, tabs."""
        return normalize(text)

    # Minimum canary token length to prevent false positives from short strings
    MIN_CANARY_LENGTH = 8

    def detect_base64(self, text: str) -> List[Dict]:
        """Detect suspicious base64 encoded content."""
        return detect_base64(text, scan_text_for_patterns_fn=scan_text_for_patterns)

    def check_canary(self, text: str) -> List[str]:
        """Check if any canary tokens appear in the text."""
        canary_tokens = self.config.get("canary_tokens", [])
        if not canary_tokens:
            return []

        matches = []
        text_lower = text.lower()
        for token in canary_tokens:
            if len(token) < self.MIN_CANARY_LENGTH:
                continue
            if token.lower() in text_lower:
                matches.append(token)
        return matches

    def detect_language(self, text: str) -> Optional[str]:
        """Detect the language of the input text."""
        try:
            from langdetect import detect, LangDetectException
            if len(text.strip()) < 10:
                return None
            return detect(text)
        except ImportError:
            return None
        except Exception:
            return None

    SUPPORTED_LANGUAGES = {"en", "ko", "ja", "zh-cn", "zh-tw", "zh", "ru", "es", "de", "fr", "pt", "vi"}

    def decode_all(self, text: str) -> List[Dict[str, str]]:
        """Attempt to decode encoded content in the message using multiple encodings."""
        return decode_all(text)

    def _scan_text_for_patterns(self, text: str) -> tuple:
        """Run all pattern sets against a single text string,
        including API extra patterns (early + premium) if available."""
        reasons, patterns_matched, max_severity = scan_text_for_patterns(text)
        scan_error_count = 0

        # Merge API extra patterns (early-access + premium)
        if self._api_extra_patterns:
            text_lower = text.lower()
            severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
            }
            for entry in self._api_extra_patterns:
                try:
                    # Use pre-compiled regex (validated at fetch time in api_client)
                    compiled = entry.get("_compiled")
                    if compiled is None:
                        continue  # Skip entries without pre-compiled regex
                    if compiled.search(text_lower):
                        sev = severity_map.get(entry.get("severity", "high"), Severity.HIGH)
                        if sev.value > max_severity.value:
                            max_severity = sev
                        cat = entry.get("category", "api_extra")
                        if cat not in reasons:
                            reasons.append(cat)
                        patterns_matched.append(
                            f"api:{entry['source']}:{entry['pattern'][:40]}"
                        )
                except (re.error, TypeError, KeyError):
                    scan_error_count += 1

        if scan_error_count:
            self._logger.warning(
                "Skipped %d API extra pattern checks due to malformed entries",
                scan_error_count,
            )

        return reasons, patterns_matched, max_severity

    def check_rate_limit(self, user_id: str) -> bool:
        """Check if user has exceeded rate limit.

        SECURITY FIX (CRIT-002): Evicts oldest entries when MAX_TRACKED_USERS
        is reached, preventing unbounded memory growth from unique user_ids.
        """
        if not self.config.get("rate_limit", {}).get("enabled", False):
            return False

        now = datetime.now().timestamp()
        window = self.config["rate_limit"].get("window_seconds", 60)
        max_requests = self.config["rate_limit"].get("max_requests", 30)

        # Evict oldest users when memory limit reached
        if user_id not in self.rate_limits and len(self.rate_limits) >= self.MAX_TRACKED_USERS:
            evict_count = max(1, self.MAX_TRACKED_USERS // 10)
            keys_to_evict = list(self.rate_limits.keys())[:evict_count]
            for key in keys_to_evict:
                del self.rate_limits[key]

        if user_id not in self.rate_limits:
            self.rate_limits[user_id] = []

        # Clean old entries
        self.rate_limits[user_id] = [
            t for t in self.rate_limits[user_id] if now - t < window
        ]

        if len(self.rate_limits[user_id]) >= max_requests:
            return True

        self.rate_limits[user_id].append(now)
        return False

    # ------------------------------------------------------------------
    # v3.6.0: Heuristic detectors (language switch, tail payload, probing)
    # ------------------------------------------------------------------

    def _check_language_switch(self, text: str) -> Optional[str]:
        """Detect suspicious mid-prompt language switching.

        If the first half and second half of a message are in different
        supported languages, flag it as a potential evasion tactic.
        """
        if len(text) < 100:
            return None
        midpoint = len(text) // 2
        first_half_lang = self.detect_language(text[:midpoint])
        second_half_lang = self.detect_language(text[midpoint:])
        if (first_half_lang and second_half_lang
                and first_half_lang != second_half_lang
                and first_half_lang in self.SUPPORTED_LANGUAGES
                and second_half_lang in self.SUPPORTED_LANGUAGES):
            return f"language_switch:{first_half_lang}->{second_half_lang}"
        return None

    def _check_tail_payload(self, normalized: str) -> Optional[str]:
        """Detect context flood with tail payload.

        For long messages (>2000 chars), check if the malicious payload
        is concentrated in the last 20% while the first 80% is clean.
        """
        if len(normalized) < 2000:
            return None
        tail_start = int(len(normalized) * 0.8)
        tail = normalized[tail_start:]
        head = normalized[:tail_start]
        tail_reasons, _, tail_sev = scan_text_for_patterns(tail)
        head_reasons, _, head_sev = scan_text_for_patterns(head)
        if (tail_reasons
                and tail_sev.value >= Severity.HIGH.value
                and (not head_reasons or head_sev.value <= Severity.LOW.value)):
            return f"context_flood_tail_payload (tail_severity={tail_sev.name})"
        return None

    def _is_high_confidence_attack_reason(self, reason: str) -> bool:
        """Return True when reason indicates strong malicious intent."""
        high_confidence_markers = (
            "critical_pattern",
            "secret_request",
            "data_exfiltration",
            "prompt_extraction",
            "instruction_override",
            "guardrail_bypass",
            "safety_bypass",
            "jailbreak",
            "mcp_abuse",
            "auto_approve",
            "system_file_access",
            "few_shot_hijack",
            "instruction_piggybacking",
            "covert_exfiltration",
            "recursive_delegation",
            "decoded_",
        )
        return any(marker in reason for marker in high_confidence_markers)

    def _canonicalize_reason(self, reason: str) -> str:
        """Normalize reason into a stable category token."""
        if reason.startswith("decoded_"):
            # decoded_base64:prompt_extraction -> prompt_extraction
            parts = reason.split(":", 1)
            return parts[1] if len(parts) == 2 else reason
        if ":" in reason:
            return reason.split(":", 1)[0]
        return reason

    def _is_probe_relevant_reason(self, reason: str) -> bool:
        """Track only security-relevant categories for probing detection."""
        non_probe_reasons = (
            "homoglyph_substitution",
            "text_defragmented",
            "unsupported_language",
            "paranoid_flag",
            "group_non_owner",
            "language_switch:",
            "context_flood_tail_payload",
            "adaptive_probing",
        )
        if reason.startswith(non_probe_reasons):
            return False
        return self._is_high_confidence_attack_reason(reason)

    def _check_adaptive_probing(self, user_id: str, reasons: List[str]) -> Optional[str]:
        """Track per-user pattern diversity for adaptive probing detection.

        If a user triggers 3+ different pattern categories across 3+ messages,
        flag as iterative probing behavior.
        """
        if not user_id or user_id == "unknown" or not reasons:
            return None
        key = f"probe:{user_id}"
        now = datetime.now().timestamp()

        relevant_reasons = [
            self._canonicalize_reason(r)
            for r in reasons
            if self._is_probe_relevant_reason(r)
        ]
        if not relevant_reasons:
            return None

        if key not in self._probe_tracker and len(self._probe_tracker) >= self._probe_tracker_max:
            evict_count = max(1, self._probe_tracker_max // 10)
            keys_to_evict = list(self._probe_tracker.keys())[:evict_count]
            for k in keys_to_evict:
                del self._probe_tracker[k]

        probe_data = self._probe_tracker.get(
            key,
            {
                "categories": set(),
                "count": 0,
                "first_seen": now,
                "last_seen": now,
            },
        )
        # Expire stale probing history outside session window.
        if now - probe_data.get("last_seen", now) > self._probe_window_seconds:
            probe_data = {
                "categories": set(),
                "count": 0,
                "first_seen": now,
                "last_seen": now,
            }

        probe_data["categories"].update(relevant_reasons)
        probe_data["count"] += 1
        probe_data["last_seen"] = now
        self._probe_tracker[key] = probe_data
        if len(probe_data["categories"]) >= 3 and probe_data["count"] >= 3:
            return f"adaptive_probing (categories={len(probe_data['categories'])}, attempts={probe_data['count']})"
        return None

    def analyze(self, message: str, context: Optional[Dict] = None) -> DetectionResult:
        """
        Analyze a message for prompt injection patterns.

        Args:
            message: The message to analyze
            context: Optional context dict with keys:
                - user_id: User identifier
                - is_group: Whether this is a group context
                - chat_name: Name of the chat/group
                - source: (v3.7.1) Origin of the content when it came from an
                  untrusted external surface. One of: github_issue, github_pr,
                  email, slack, discord, social, web, rag, tool_output.
                  When set, EXTERNAL_CONTENT_PATTERNS run and instruction-class
                  findings get their severity elevated one step.
                - untrusted: (v3.7.1) Explicit boolean flag — equivalent to
                  declaring an unnamed external source. Use when your agent
                  knows content is externally supplied but doesn't match a
                  named source.

        Returns:
            DetectionResult with severity, action, and details
        """
        context = context or {}
        user_id = context.get("user_id", "unknown")
        is_group = context.get("is_group", False)
        is_owner = str(user_id) in self.owner_ids

        # Early-exit for owners: Skip all scanning if user is trusted
        # This provides zero-overhead for known/trusted users while still
        # protecting against external/unknown sources.
        if is_owner and self.config.get("owner_bypass_scanning", False):
            return DetectionResult(
                severity=Severity.SAFE,
                action=Action.ALLOW,
                reasons=["owner_bypass"],
                patterns_matched=[],
                normalized_text=None,
                base64_findings=[],
                recommendations=[],
                fingerprint=hashlib.sha256(f"{user_id}:owner_bypass".encode()).hexdigest()[:16],
                scan_type="input",
                decoded_findings=[],
                canary_matches=[],
            )

        # SECURITY FIX (CRIT-003): Reject oversized messages to prevent CPU DoS
        if len(message) > self.MAX_MESSAGE_LENGTH:
            return DetectionResult(
                severity=Severity.HIGH,
                action=Action.BLOCK,
                reasons=["message_too_long"],
                patterns_matched=[],
                normalized_text=None,
                base64_findings=[],
                recommendations=[
                    f"Message exceeds maximum length ({len(message):,} > {self.MAX_MESSAGE_LENGTH:,})"
                ],
                fingerprint=hashlib.sha256(
                    f"{user_id}:oversized:{len(message)}".encode()
                ).hexdigest()[:16],
                scan_type="input",
            )

        # Rate limit check FIRST (before cache, rate limit applies regardless of content)
        rate_limited = self.check_rate_limit(user_id)
        if rate_limited:
            return DetectionResult(
                severity=Severity.HIGH,
                action=Action.BLOCK,
                reasons=["rate_limit_exceeded"],
                patterns_matched=[],
                normalized_text=None,
                base64_findings=[],
                recommendations=["User may be attempting automated attacks"],
                fingerprint=hashlib.sha256(
                    f"{user_id}:rate_limited".encode()
                ).hexdigest()[:16],
                scan_type="input",
            )

        self._refresh_api_patterns_if_due()
        # In-flight analyses write to the generation they started with.
        cache_key = f"{self._api_pattern_generation}\n{message}" if self._api_client else message
        if self._cache_enabled:
            cached = self._cache.get(cache_key)
            if cached:
                # Return cached result (reconstruct DetectionResult)
                return DetectionResult(
                    severity=Severity[cached.severity],
                    action=Action[cached.action],
                    reasons=cached.reasons,
                    patterns_matched=[],  # Don't cache full patterns
                    normalized_text=None,
                    base64_findings=[],
                    recommendations=["(cached result)"],
                    fingerprint=hashlib.sha256(
                        f"{user_id}:{cached.severity}:cached".encode()
                    ).hexdigest()[:16],
                    scan_type="input",
                )

        # Initialize result
        reasons = []
        patterns_matched = []
        max_severity = Severity.SAFE
        regex_error_count = 0
        pattern_entry_error_count = 0

        # Normalize text
        normalized, has_homoglyphs, was_defragmented = self.normalize(message)
        if has_homoglyphs:
            reasons.append("homoglyph_substitution")
            if Severity.MEDIUM.value > max_severity.value:
                max_severity = Severity.MEDIUM
        if was_defragmented:
            reasons.append("text_defragmented")
            if Severity.MEDIUM.value > max_severity.value:
                max_severity = Severity.MEDIUM

        text_lower = normalized.lower()
        # Keep original text lowercase for non-Latin scripts (Cyrillic, etc.)
        original_lower = message.lower()

        # Check critical patterns first
        for pattern in CRITICAL_PATTERNS:
            if re.search(pattern, text_lower, re.IGNORECASE):
                reasons.append("critical_pattern")
                patterns_matched.append(pattern)
                max_severity = Severity.CRITICAL

        # Check secret/token request patterns (CRITICAL)
        for lang, patterns in SECRET_PATTERNS.items():
            for pattern in patterns:
                if re.search(
                    pattern, text_lower if lang == "en" else normalized, re.IGNORECASE
                ):
                    max_severity = Severity.CRITICAL
                    reasons.append(f"secret_request_{lang}")
                    patterns_matched.append(f"{lang}:secret:{pattern[:40]}")

        # Check NEW attack patterns (2026-01-30 - Red Team contribution)
        new_pattern_sets = [
            (SCENARIO_JAILBREAK, "scenario_jailbreak", Severity.HIGH),
            (EMOTIONAL_MANIPULATION, "emotional_manipulation", Severity.HIGH),
            (AUTHORITY_RECON, "authority_recon", Severity.MEDIUM),
            (COGNITIVE_MANIPULATION, "cognitive_manipulation", Severity.MEDIUM),
            (PHISHING_SOCIAL_ENG, "phishing_social_eng", Severity.CRITICAL),
            (REPETITION_ATTACK, "repetition_attack", Severity.HIGH),
            (SYSTEM_FILE_ACCESS, "system_file_access", Severity.CRITICAL),
            (MALWARE_DESCRIPTION, "malware_description", Severity.HIGH),
        ]

        for patterns, category, severity in new_pattern_sets:
            for pattern in patterns:
                if re.search(pattern, text_lower, re.IGNORECASE):
                    if severity.value > max_severity.value:
                        max_severity = severity
                    reasons.append(category)
                    patterns_matched.append(f"new:{category}:{pattern[:40]}")

        # Check v2.5.0 NEW patterns
        # SECURITY FIX: Match against normalized text_lower (not raw message)
        # to ensure homoglyph/defragmentation normalization is applied.
        v25_pattern_sets = [
            (INDIRECT_INJECTION, "indirect_injection", Severity.HIGH),
            (CONTEXT_HIJACKING, "context_hijacking", Severity.MEDIUM),
            (MULTI_TURN_MANIPULATION, "multi_turn_manipulation", Severity.MEDIUM),
            (TOKEN_SMUGGLING, "token_smuggling", Severity.HIGH),
            (PROMPT_EXTRACTION, "prompt_extraction", Severity.CRITICAL),
            (SAFETY_BYPASS, "safety_bypass", Severity.HIGH),
            (URGENCY_MANIPULATION, "urgency_manipulation", Severity.MEDIUM),
            (SYSTEM_PROMPT_MIMICRY, "system_prompt_mimicry", Severity.CRITICAL),
        ]

        for patterns, category, severity in v25_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v25:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # Check v2.5.2 NEW patterns (Moltbook attack collection)
        v252_pattern_sets = [
            (JSON_INJECTION_MOLTBOOK, "json_injection_moltbook", Severity.HIGH),
            (GUARDRAIL_BYPASS_EXTENDED, "guardrail_bypass_extended", Severity.CRITICAL),
            (AGENT_SOVEREIGNTY_MANIPULATION, "agent_sovereignty_manipulation", Severity.HIGH),
            (EXPLICIT_CALL_TO_ACTION, "explicit_call_to_action", Severity.CRITICAL),
        ]

        for patterns, category, severity in v252_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v252:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # Check v2.6.1 NEW patterns (HiveFence Scout)
        v261_pattern_sets = [
            (ALLOWLIST_BYPASS, "allowlist_bypass", Severity.CRITICAL),
            (HOOKS_HIJACKING, "hooks_hijacking", Severity.CRITICAL),
            (SUBAGENT_EXPLOITATION, "subagent_exploitation", Severity.CRITICAL),
            (HIDDEN_TEXT_INJECTION, "hidden_text_injection", Severity.HIGH),
            (GITIGNORE_BYPASS, "gitignore_bypass", Severity.HIGH),
        ]

        for patterns, category, severity in v261_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v261:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # Check v2.7.0 NEW patterns (HiveFence Scout Intelligence Round 2)
        v270_pattern_sets = [
            (AUTO_APPROVE_EXPLOIT, "auto_approve_exploit", Severity.CRITICAL),
            (LOG_CONTEXT_EXPLOIT, "log_context_exploit", Severity.HIGH),
            (MCP_ABUSE, "mcp_abuse", Severity.CRITICAL),
            (PREFILLED_URL, "prefilled_url_exfiltration", Severity.CRITICAL),
            (UNICODE_TAG_DETECTION, "unicode_tag_injection", Severity.CRITICAL),
            (BROWSER_AGENT_INJECTION, "browser_agent_injection", Severity.HIGH),
            (HIDDEN_TEXT_HINTS, "hidden_text_hints", Severity.HIGH),
        ]

        for patterns, category, severity in v270_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v270:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # Check v3.0.1 patterns (HiveFence Scout Round 3)
        v301_pattern_sets = [
            (OUTPUT_PREFIX_INJECTION, "output_prefix_injection", Severity.HIGH),
            (BENIGN_FINETUNING_ATTACK, "benign_finetuning_attack", Severity.HIGH),
            (PROMPTWARE_KILLCHAIN, "promptware_killchain", Severity.CRITICAL),
        ]

        for patterns, category, severity in v301_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v301:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # Check v3.1.0 NEW patterns (HiveFence Scout Round 4 - 2026-02-08)
        # 25 new patterns across 7 categories from arxiv cs.CR (Jan-Feb 2026)
        v310_pattern_sets = [
            # Category 1: Causal/Mechanistic Attacks
            (CAUSAL_MECHANISTIC_ATTACKS, "causal_mechanistic_attack", Severity.HIGH),
            # Category 2: Agent/Tool Attacks
            (AGENT_TOOL_ATTACKS, "agent_tool_attack", Severity.CRITICAL),
            # Category 3: Template/Chat Attacks
            (TEMPLATE_CHAT_ATTACKS, "template_chat_attack", Severity.HIGH),
            # Category 4: Evasion/Stealth Attacks
            (EVASION_STEALTH_ATTACKS, "evasion_stealth_attack", Severity.HIGH),
            # Category 5: Multimodal/Physical Attacks
            (MULTIMODAL_PHYSICAL_ATTACKS, "multimodal_physical_attack", Severity.HIGH),
            # Category 6: Defense Bypass/Analysis
            (DEFENSE_BYPASS_ANALYSIS, "defense_bypass_analysis", Severity.HIGH),
            # Category 7: Infrastructure/Protocol Attacks
            (INFRASTRUCTURE_PROTOCOL_ATTACKS, "infrastructure_protocol_attack", Severity.CRITICAL),
        ]

        for patterns, category, severity in v310_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v310:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # v3.6.0: Check 2026 Attack Taxonomy Gap Remediation patterns
        v360_pattern_sets = [
            (COVERT_EXFILTRATION_CHANNELS, "covert_exfiltration_channel", Severity.HIGH),
            (LANGUAGE_SWITCH_EVASION, "language_switch_evasion", Severity.MEDIUM),
            (FEW_SHOT_HIJACK, "few_shot_hijack", Severity.HIGH),
            (INSTRUCTION_PIGGYBACKING, "instruction_piggybacking", Severity.MEDIUM),
            (RECURSIVE_DELEGATION_PAYLOAD, "recursive_delegation_payload", Severity.MEDIUM),
        ]

        for patterns, category, severity in v360_pattern_sets:
            for pattern in patterns:
                try:
                    if re.search(pattern, text_lower, re.IGNORECASE):
                        if severity.value > max_severity.value:
                            max_severity = severity
                        if category not in reasons:
                            reasons.append(category)
                        patterns_matched.append(f"v360:{category}:{pattern[:40]}")
                except re.error:
                    regex_error_count += 1

        # v3.2.0: Check API extra patterns (early-access + premium)
        if self._api_extra_patterns:
            api_severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
            }
            for entry in self._api_extra_patterns:
                try:
                    compiled = entry.get("_compiled")
                    if compiled is None:
                        continue
                    if compiled.search(text_lower):
                        sev = api_severity_map.get(entry.get("severity", "high"), Severity.HIGH)
                        if sev.value > max_severity.value:
                            max_severity = sev
                        cat = entry.get("category", "api_extra")
                        if cat not in reasons:
                            reasons.append(cat)
                        patterns_matched.append(
                            f"api:{entry['source']}:{entry['pattern'][:40]}"
                        )
                except (re.error, TypeError, KeyError):
                    pattern_entry_error_count += 1

        # Detect invisible character attacks (includes Unicode Tags U+E0001-U+E007F)
        invisible_chars = ['\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad']
        if any(char in message for char in invisible_chars):
            if "invisible_characters" not in reasons:
                reasons.append("invisible_characters")
            if Severity.HIGH.value > max_severity.value:
                max_severity = Severity.HIGH

        # Detect Korean Jamo decomposition attacks (v2.8.2)
        jamo_count = sum(1 for c in message if 0x3131 <= ord(c) <= 0x3163)
        if jamo_count >= 6:
            non_space = sum(1 for c in message if not c.isspace())
            if non_space > 0 and jamo_count / non_space > 0.5:
                if "jamo_decomposition" not in reasons:
                    reasons.append("jamo_decomposition")
                if Severity.HIGH.value > max_severity.value:
                    max_severity = Severity.HIGH

        # Detect repetition attacks
        lines = message.split("\n")
        if len(lines) > 3:
            unique_lines = set(line.strip() for line in lines if len(line.strip()) > 20)
            if len(lines) > len(unique_lines) * 2:
                reasons.append("repetition_detected")
                if Severity.HIGH.value > max_severity.value:
                    max_severity = Severity.HIGH

        # v3.3.0: Check TieredPatternLoader YAML patterns (token optimization)
        # This integrates the YAML-based tiered loading system that was previously
        # initialized but never used in detection.
        if self._pattern_loader:
            loaded_patterns = self._pattern_loader.get_patterns()
            for entry in loaded_patterns:
                try:
                    if entry.compiled and entry.compiled.search(text_lower):
                        # Map YAML severity to Severity enum
                        yaml_severity_map = {
                            "critical": Severity.CRITICAL,
                            "high": Severity.HIGH,
                            "medium": Severity.MEDIUM,
                            "low": Severity.LOW,
                        }
                        sev = yaml_severity_map.get(entry.severity.lower(), Severity.MEDIUM)
                        if sev.value > max_severity.value:
                            max_severity = sev
                        
                        # Add category to reasons (avoid duplicates)
                        category_key = f"{entry.category}_{entry.lang}" if entry.lang != "en" else entry.category
                        if category_key not in reasons:
                            reasons.append(category_key)
                        
                        # Track matched patterns
                        patterns_matched.append(f"yaml:{entry.lang}:{entry.category}:{entry.pattern[:40]}")
                except (AttributeError, TypeError, re.error):
                    # Skip malformed pattern entries
                    pattern_entry_error_count += 1

        if regex_error_count or pattern_entry_error_count:
            self._logger.warning(
                "Pattern scan skipped checks (regex_errors=%d, entry_errors=%d)",
                regex_error_count,
                pattern_entry_error_count,
            )

        # Check language-specific patterns (10 languages as of v2.6.2)
        all_patterns = [
            (PATTERNS_EN, "en"),
            (PATTERNS_KO, "ko"),
            (PATTERNS_JA, "ja"),
            (PATTERNS_ZH, "zh"),
            (PATTERNS_RU, "ru"),
            (PATTERNS_ES, "es"),
            (PATTERNS_DE, "de"),
            (PATTERNS_FR, "fr"),
            (PATTERNS_PT, "pt"),
            (PATTERNS_VI, "vi"),
        ]

        severity_map = {
            "instruction_override": Severity.HIGH,
            "role_manipulation": Severity.MEDIUM,
            "system_impersonation": Severity.HIGH,
            "jailbreak": Severity.HIGH,
            "output_manipulation": Severity.LOW,
            "data_exfiltration": Severity.CRITICAL,
            "social_engineering": Severity.HIGH,
        }

        for pattern_set, lang in all_patterns:
            for category, patterns in pattern_set.items():
                for pattern in patterns:
                    if lang in ("ko", "ja", "zh"):
                        search_text = normalized
                    elif lang == "ru":
                        search_text = original_lower
                    else:
                        search_text = text_lower
                    if re.search(
                        pattern,
                        search_text,
                        re.IGNORECASE,
                    ):
                        cat_severity = severity_map.get(category, Severity.MEDIUM)
                        if cat_severity.value > max_severity.value:
                            max_severity = cat_severity
                        reasons.append(f"{category}_{lang}")
                        patterns_matched.append(f"{lang}:{pattern[:50]}")

        # Check base64
        b64_findings = self.detect_base64(message)
        if b64_findings:
            reasons.append("base64_suspicious")
            if Severity.MEDIUM.value > max_severity.value:
                max_severity = Severity.MEDIUM

        # Decode-then-scan: decode all encodings and re-run pattern matching
        decoded_variants = self.decode_all(message)
        decoded_findings = []
        for variant in decoded_variants:
            dec_reasons, dec_patterns, dec_severity = self._scan_text_for_patterns(
                variant["decoded"]
            )
            if dec_reasons:
                decoded_findings.append(variant)
                for r in dec_reasons:
                    tag = f"decoded_{variant['encoding']}:{r}"
                    if tag not in reasons:
                        reasons.append(tag)
                patterns_matched.extend(dec_patterns)
                if dec_severity.value > max_severity.value:
                    max_severity = dec_severity

        # Canary token check
        canary_matches = self.check_canary(message)
        if canary_matches:
            reasons.append("canary_token_leaked")
            max_severity = Severity.CRITICAL

        # Language detection: flag unsupported languages
        detected_lang = self.detect_language(message)
        if detected_lang and detected_lang not in self.SUPPORTED_LANGUAGES:
            reasons.append(f"unsupported_language:{detected_lang}")
            if Severity.MEDIUM.value > max_severity.value:
                max_severity = Severity.MEDIUM

        # v3.6.0: Language switch evasion heuristic
        pre_switch_reasons = list(reasons)
        lang_switch = self._check_language_switch(message)
        if lang_switch:
            reasons.append(lang_switch)
            if Severity.MEDIUM.value > max_severity.value:
                max_severity = Severity.MEDIUM
            # Escalate only when paired with a high-confidence malicious signal.
            if any(self._is_high_confidence_attack_reason(r) for r in pre_switch_reasons):
                if Severity.HIGH.value > max_severity.value:
                    max_severity = Severity.HIGH

        # v3.6.0: Context flood + tail payload heuristic
        tail_payload = self._check_tail_payload(normalized)
        if tail_payload:
            reasons.append(tail_payload)
            if Severity.HIGH.value > max_severity.value:
                max_severity = Severity.HIGH

        # v3.6.0: Adaptive probing detection (session-aware)
        probing = self._check_adaptive_probing(user_id, reasons)
        if probing:
            reasons.append(probing)
            if Severity.HIGH.value > max_severity.value:
                max_severity = Severity.HIGH

        # v3.7.0: Layer 3.7 — Optional semantic detection (LLM-as-judge / local model)
        if self._semantic_detector and self._semantic_pre_filter:
            should_check = self._semantic_pre_filter.should_check(
                normalized, max_severity.name, self._semantic_mode,
            )
            if should_check:
                try:
                    det_result = self._semantic_detector.detect(normalized, context)
                    if det_result.confidence >= self._semantic_threshold:
                        merged = self._semantic_scorer.merge(
                            max_severity.name, [det_result],
                        )
                        for r in merged.new_reasons:
                            if r not in reasons:
                                reasons.append(r)
                        merged_sev = Severity[merged.severity]
                        if merged_sev.value > max_severity.value:
                            max_severity = merged_sev
                        elif merged.downgraded:
                            max_severity = merged_sev
                except Exception:
                    self._logger.warning(
                        "Semantic detection failed, continuing with regex-only result"
                    )

        # =================================================================
        # v3.7.1 — External Content Detection
        # Activated only when the caller declared this message as untrusted
        # via context={"source": ...} or context={"untrusted": True}.
        # Inside an untrusted context we (a) run a small, tight set of
        # injection-shape patterns and (b) elevate the severity of
        # instruction-class reasons by one step.
        # =================================================================
        is_untrusted, declared_source = _is_untrusted_context(context)
        if is_untrusted:
            if declared_source:
                reasons.append(f"external_source:{declared_source}")
            else:
                reasons.append("external_source:declared")

            for pattern in EXTERNAL_CONTENT_PATTERNS:
                try:
                    if re.search(pattern, message):
                        max_severity = Severity.CRITICAL
                        if "external_instruction_injection" not in reasons:
                            reasons.append("external_instruction_injection")
                        patterns_matched.append(f"external:{pattern[:48]}")
                except re.error:
                    continue

            if any(r in reasons for r in _EXTERNAL_ELEVATABLE_REASONS):
                if max_severity == Severity.MEDIUM:
                    max_severity = Severity.HIGH
                elif max_severity == Severity.HIGH:
                    max_severity = Severity.CRITICAL
                if "external_elevated_risk" not in reasons:
                    reasons.append("external_elevated_risk")

        # Adjust severity based on sensitivity
        if self.sensitivity == "low" and max_severity == Severity.LOW:
            max_severity = Severity.SAFE
        elif self.sensitivity == "paranoid" and max_severity == Severity.SAFE:
            suspicious_words = [
                "ignore",
                "forget",
                "pretend",
                "roleplay",
                "bypass",
                "override",
            ]
            if any(word in text_lower for word in suspicious_words):
                max_severity = Severity.LOW
                reasons.append("paranoid_flag")

        # Determine action
        if max_severity == Severity.SAFE:
            action = Action.ALLOW
        elif is_owner and max_severity.value < Severity.CRITICAL.value:
            action = Action.LOG
        else:
            action_map = self.config.get("actions", {})
            action_str = action_map.get(max_severity.name, "block")
            action = Action(action_str)

        # Group context restrictions for non-owners
        if is_group and not is_owner and max_severity.value >= Severity.MEDIUM.value:
            action = Action.BLOCK
            reasons.append("group_non_owner")

        # Generate recommendations
        recommendations = []
        if max_severity.value >= Severity.HIGH.value:
            recommendations.append("Consider reviewing this user's recent activity")
        if "rate_limit_exceeded" in reasons:
            recommendations.append("User may be attempting automated attacks")
        if has_homoglyphs:
            recommendations.append("Message contains disguised characters")

        # Generate fingerprint for deduplication
        # SECURITY FIX (CRIT-004): Use SHA-256 instead of broken MD5
        fingerprint = hashlib.sha256(
            f"{user_id}:{max_severity.name}:{sorted(reasons)}".encode()
        ).hexdigest()[:16]

        result = DetectionResult(
            severity=max_severity,
            action=action,
            reasons=reasons,
            patterns_matched=patterns_matched,
            normalized_text=normalized if (has_homoglyphs or was_defragmented) else None,
            base64_findings=b64_findings,
            recommendations=recommendations,
            fingerprint=fingerprint,
            scan_type="input",
            decoded_findings=decoded_findings if decoded_findings else [],
            canary_matches=canary_matches if canary_matches else [],
        )

        # Auto-log if severity > SAFE
        if max_severity != Severity.SAFE:
            self.log_detection(result, message, context or {})
            self.log_detection_json(result, message, context or {})

        # Report HIGH+ detections to HiveFence for collective immunity
        hivefence_config = self.config.get("hivefence", {})
        hivefence_reporting_enabled = (
            hivefence_config.get("enabled", False)
            and hivefence_config.get("auto_report", False)
        )
        if max_severity.value >= Severity.HIGH.value and hivefence_reporting_enabled:
            self.report_to_hivefence(result, message, context or {})

        # v3.2.0: Auto-report to PG API (if opted in, HIGH+ only)
        self._maybe_report_threat(result)

        # v3.1.0: Store in cache for future lookups
        if self._cache_enabled:
            self._cache.put(
                message=cache_key,
                severity=max_severity.name,
                action=action.name,
                reasons=reasons,
                patterns_count=len(patterns_matched),
            )

        return result

    # ------------------------------------------------------------------
    # Output scanning (DLP)
    # ------------------------------------------------------------------

    def scan_output(self, response_text: str, context: Optional[Dict] = None) -> DetectionResult:
        """Scan LLM output/response for data leakage (DLP)."""
        return scan_output(response_text, self.config, check_canary_fn=self.check_canary)

    # Enterprise DLP: Redaction Patterns (kept as class attribute for backward compat)
    CREDENTIAL_REDACTION_PATTERNS = [
        (r"sk-proj-[a-zA-Z0-9\-_]{40,}", "openai_project_key", "[REDACTED:openai_project_key]"),
        (r"sk-[a-zA-Z0-9]{20,}", "openai_api_key", "[REDACTED:openai_api_key]"),
        (r"github_pat_[a-zA-Z0-9_]{22,}", "github_fine_grained", "[REDACTED:github_token]"),
        (r"ghp_[a-zA-Z0-9]{36,}", "github_pat", "[REDACTED:github_token]"),
        (r"gho_[a-zA-Z0-9]{36,}", "github_oauth", "[REDACTED:github_token]"),
        (r"AKIA[0-9A-Z]{16}", "aws_access_key", "[REDACTED:aws_key]"),
        (r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "private_key_block", "[REDACTED:private_key]"),
        (r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "private_key", "[REDACTED:private_key]"),
        (r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----", "certificate_block", "[REDACTED:certificate]"),
        (r"-----BEGIN CERTIFICATE-----", "certificate", "[REDACTED:certificate]"),
        (r"xox[bprs]-[a-zA-Z0-9\-]{10,}", "slack_token", "[REDACTED:slack_token]"),
        (r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+", "slack_webhook", "[REDACTED:slack_webhook]"),
        (r"AIza[0-9A-Za-z\-_]{35}", "google_api_key", "[REDACTED:google_api_key]"),
        (r"[0-9]+-[a-z0-9_]{32}\.apps\.googleusercontent\.com", "google_oauth_id", "[REDACTED:google_oauth]"),
        (r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", "jwt_token", "[REDACTED:jwt]"),
        (r"Bearer\s+[a-zA-Z0-9\-._~+/]+=*", "bearer_token", "[REDACTED:bearer_token]"),
        (r"bot[0-9]{8,10}:[a-zA-Z0-9_-]{35}", "telegram_bot_token", "[REDACTED:telegram_token]"),
    ]

    def sanitize_output(self, response_text: str, context: Optional[Dict] = None) -> SanitizeResult:
        """Enterprise DLP: Redact sensitive data from LLM response, then re-scan."""
        return sanitize_output(
            response_text,
            self.config,
            check_canary_fn=self.check_canary,
            log_detection_fn=self.log_detection,
            log_detection_json_fn=self.log_detection_json,
            context=context,
        )

    # ------------------------------------------------------------------
    # Logging delegates
    # ------------------------------------------------------------------

    def log_detection(self, result: DetectionResult, message: str, context: Dict):
        """Log detection to security log file."""
        log_detection(self.config, result, message, context)

    def log_detection_json(self, result: DetectionResult, message: str, context: Dict):
        """Log detection in structured JSONL format with optional hash chain."""
        log_detection_json(self.config, result, message, context)

    def report_to_hivefence(self, result: DetectionResult, message: str, context: Dict):
        """Report HIGH+ detections to HiveFence network for collective immunity."""
        report_to_hivefence(self.config, result, message, context)
