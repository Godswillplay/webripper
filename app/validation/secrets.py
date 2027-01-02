"""
SecretsValidator — Proof-based verification for candidate secrets and API keys.

Methodology:
  1. Extracts candidate secret token from finding evidence / metadata.
  2. Documentation Bait & Placeholder Filter:
     - Rejects known documentation sample keys (e.g. AKIAIOSFODNN7EXAMPLE, AIzaSyDummyKeyForTesting).
     - Rejects strings containing 'example', 'placeholder', 'dummy', 'sample', 'changeme', etc.
  3. Structural & Entropy Verification:
     - Computes Shannon entropy (H = -sum(p * log2(p))).
     - Rejects zero-entropy, repetitive ('aaaaaa'), sequential ('123456'), or low-entropy tokens (< 3.0 bits/char for long tokens).
     - Validates token character variety and length requirements.
  4. Confirms ONLY if:
     - Token matches recognized credential pattern.
     - Token possesses high Shannon entropy indicating genuine cryptographic randomness.
     - Non-example / non-documentation criteria are strictly satisfied.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple

from ..models import Finding, Severity
from .base import BaseValidator
from .negative_control import silent_control


_DOCUMENTATION_BAIT_BLACKLIST = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AIzaSyDummyKeyForTesting",
    "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc",
}

_BAIT_SUBSTRINGS = (
    "example",
    "placeholder",
    "dummy",
    "sample",
    "changeme",
    "your_token",
    "your_key",
    "your-api-key",
    "your_api_key",
    "insert_key_here",
    "secret_key_here",
    "test_key",
    "fake",
    "xxxxxx",
    "000000",
    "123456",
    "process.env",
    "os.environ",
    "replace_me",
    "your_secret",
    "sk_test_",
    "pk_test_",
)

_NON_SECRET_PATTERN_NAMES = frozenset({
    "internal ip address",
    "internal/staging url",
    "debug mode enabled",
    "todo with secret reference",
    "aws s3 bucket",
    "s3 protocol url",
    "firebase url",
    "gcp service account",
    "authorization header",
    "stripe live publishable key",
    "google oauth client",
})

_FALLBACK_CRED_KEY_RE = re.compile(
    r"^(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|auth[_-]?token|"
    r"access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|credential)\b",
    re.IGNORECASE,
)


def _is_sequential_placeholder(token: str) -> bool:
    """Detect long monotonic ASCII/hex sequences (e.g. abcdefghij, 0123456789abcdef)."""
    if len(token) < 10:
        return False
    run_asc = 1
    run_desc = 1
    for i in range(1, len(token)):
        diff = ord(token[i]) - ord(token[i - 1])
        if diff == 1:
            run_asc += 1
            run_desc = 1
        elif diff == -1:
            run_desc += 1
            run_asc = 1
        else:
            run_asc = 1
            run_desc = 1
        if run_asc >= 10 or run_desc >= 10:
            return True
    return False


def compute_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts: Dict[str, int] = {}
    for char in data:
        counts[char] = counts.get(char, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def mask_secret(secret: str) -> str:
    """Return safely masked secret token preserving prefix and suffix."""
    if len(secret) <= 8:
        return "*" * len(secret)
    prefix_len = 4
    suffix_len = 4
    masked_middle = "*" * (len(secret) - prefix_len - suffix_len)
    return f"{secret[:prefix_len]}{masked_middle}{secret[-suffix_len:]}"


def _is_public_google_credential(finding: Finding) -> bool:
    """Public-by-design Google browser credentials.

    OAuth client ids and browser-context API keys (Maps/Places/
    Firebase/reCAPTCHA) are shipped to every visitor; entropy alone
    never proves a leak, so they must not elevate to VERIFIED.
    Separately proven unrestricted use (metadata flag set by an
    active restriction check) is the only exception.
    """
    meta = finding.metadata if isinstance(
        getattr(finding, "metadata", None), dict) else {}
    if meta.get("unrestricted_proof") or meta.get("google_key_unrestricted"):
        return False
    pattern_name = str(meta.get("pattern_name", "") or "").lower()
    title = (finding.title or "").lower()
    hardcoded = meta.get("hardcoded_key")
    kind = ""
    if isinstance(hardcoded, dict):
        kind = str(hardcoded.get("kind", "") or "").lower()
    if pattern_name == "google oauth client" or \
            "google oauth" in title:
        return True
    if pattern_name == "google api key" or title == "google api key" \
            or kind == "google-api-key":
        if meta.get("browser_context") or meta.get("public_by_design"):
            return True
        if kind == "google-api-key":
            return True  # client-code discovery is browser context
        try:
            from ..scanners.secrets import is_browser_context
            context = str(meta.get("context", "") or "")
            return is_browser_context(
                finding.file_path or "", finding.url or "",
                f"{finding.evidence or ''} {context}")
        except Exception:
            return False
    return False


class SecretsValidator(BaseValidator):
    """Validator for candidate secret leaks and API credentials."""

    name = "secrets"

    def can_validate(self, finding: Finding) -> bool:
        """Match secret and credential candidate findings, excluding non-secret categories and INFO example credentials."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        cat = (finding.category or "").lower()
        if cat in (
            "cookies", "vulns", "forms", "endpoints", "javascript",
            "headers", "paths", "exposed_files", "cors", "graphql",
            "llmapp", "mcptarget", "emails", "tech", "scenarios", "waf",
        ):
            return False

        conf = str(getattr(finding, "confidence", "") or "").upper()
        pattern_name = str(meta.get("pattern_name", "") or "").lower()
        if conf == "INFO" or "example" in pattern_name or "documentation" in pattern_name:
            return False
        if pattern_name in _NON_SECRET_PATTERN_NAMES:
            return False
        if _is_public_google_credential(finding):
            return False

        title = (finding.title or "").lower()
        if "cookie" in title:
            return False

        if cat == "secrets":
            return True

        return any(
            isinstance(meta.get(k), str) and bool(meta.get(k).strip())
            for k in ("secret", "token", "api_key", "credential", "password")
        )

    def validate(self, finding: Finding) -> Finding:
        """Validate candidate secret token against documentation bait and entropy thresholds."""
        pattern_name = str(finding.metadata.get("pattern_name", "") or "").lower()
        if str(getattr(finding, "confidence", "") or "").upper() == "INFO" or "example" in pattern_name:
            finding.metadata["validation_note"] = "Skipped: informational / documentation example credential."
            return finding

        if _is_public_google_credential(finding):
            # Public-by-design browser credential: cap at
            # INFO/POSSIBLE, never VERIFIED on entropy alone.
            finding.severity = Severity.INFO
            if str(getattr(finding, "confidence", "") or "").upper() \
                    in ("VERIFIED", "LIKELY"):
                finding.confidence = "POSSIBLE"
            finding.metadata["browser_context"] = True
            finding.metadata["validation_note"] = (
                "Skipped: public-by-design Google browser credential; "
                "verify referrer/API restrictions -- unrestricted use "
                "must be proven separately."
            )
            return finding

        token = self._extract_token(finding)

        if not token:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "Could not extract candidate token from evidence for validation."
            return finding

        # -------------------------------------------------------------------
        # 1. Documentation Bait & Blacklist Rejection
        # -------------------------------------------------------------------
        if token in _DOCUMENTATION_BAIT_BLACKLIST:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Rejected: known documentation sample token ({token})."
            )
            return finding

        token_lower = token.lower()
        for bait in _BAIT_SUBSTRINGS:
            if bait in token_lower:
                finding.confidence = "POSSIBLE"
                finding.metadata["validation_note"] = (
                    f"Rejected: token contains placeholder/documentation bait '{bait}'."
                )
                return finding

        if _is_sequential_placeholder(token):
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "Rejected: token contains long sequential ASCII/numeric placeholder pattern."
            )
            return finding

        if token_lower.startswith(("http://", "https://")) and "hooks.slack.com/services/" not in token_lower:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "Rejected: extracted candidate is a URL, not a credential token."
            )
            return finding

        if token.startswith(("/", "./", "../")) and "-----begin" not in token_lower:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "Rejected: extracted candidate is a filesystem path, not a credential token."
            )
            return finding

        # -------------------------------------------------------------------
        # 2. Length & Character Diversity Rejection
        # -------------------------------------------------------------------
        if len(token) < 12:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Rejected: token length ({len(token)}) below minimum secret threshold (12)."
            )
            return finding

        unique_ratio = len(set(token)) / len(token)
        if unique_ratio < 0.25:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Rejected: low character diversity ({unique_ratio:.2f}) indicates repetitive placeholder."
            )
            return finding

        # -------------------------------------------------------------------
        # 3. Shannon Entropy Threshold Check
        # -------------------------------------------------------------------
        entropy = compute_shannon_entropy(token)
        required_entropy = 3.0 if len(token) >= 16 else 2.5

        if entropy < required_entropy:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Rejected: Shannon entropy {entropy:.2f} bits/char is below required threshold {required_entropy:.1f}."
            )
            return finding

        # -------------------------------------------------------------------
        # 4. Proof Packaging & Elevation to VERIFIED
        # -------------------------------------------------------------------
        masked = mask_secret(token)
        source_loc = finding.file_path or finding.url or "source_evidence"

        self.package_proof(
            finding=finding,
            request_info={
                "source": source_loc,
                "line_number": finding.line_number,
                "verification_type": "entropy_pattern_non_bait_analysis",
            },
            response_info={
                "masked_token": masked,
                "token_length": len(token),
                "shannon_entropy": round(entropy, 3),
                "required_entropy": required_entropy,
                "unique_char_ratio": round(unique_ratio, 3),
            },
            observed_delta=(
                f"Secret token validated: conforms to credential pattern, Shannon entropy "
                f"{entropy:.2f} bits/char exceeds threshold {required_entropy:.1f}, "
                f"and passed all documentation bait / placeholder checks."
            ),
            extra={
                "masked_token": masked,
                "entropy": round(entropy, 3),
            },
            negative_control=silent_control(
                "bait_placeholder_decoys",
                bait_patterns_checked=len(_BAIT_SUBSTRINGS),
                bait_matched=False, placeholder_matched=False),
        )
        return finding

    def _extract_token(self, finding: Finding) -> str:
        """Extract candidate secret string from finding metadata or evidence."""
        # 1. From metadata
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        for key in ("secret", "token", "match", "api_key", "password"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()

        # 2. From evidence regex matches
        evidence = finding.evidence or ""
        patterns = [
            r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----',  # Private Key Header
            r'(?:https?://)?hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{24}',  # Slack Webhook
            r'AKIA[0-9A-Z]{16}',                           # AWS Access Key ID
            r'AIza[0-9A-Za-z_-]{35}',                       # Google API Key
            r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com',  # Google OAuth Client
            r'sk_live_[0-9A-Za-z]{24,}',                    # Stripe Live Secret Key
            r'rk_live_[0-9A-Za-z]{24,}',                    # Stripe Restricted Key
            r'SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}',  # SendGrid API Key
            r'gh[pousr]_[A-Za-z0-9_]{36,}',                 # GitHub Tokens (ghp_, ghs_, gho_, ghu_, ghr_)
            r'github_pat_[A-Za-z0-9_]{22,}',                # GitHub Fine-Grained PAT
            r'glpat-[A-Za-z0-9_-]{20,}',                    # GitLab Personal Access Token
            r'npm_[A-Za-z0-9]{36,}',                        # NPM Token
            r'pypi-[A-Za-z0-9_-]{32,}',                     # PyPI Token
            r'\bkey-[0-9A-Za-z]{32}\b',                     # Mailgun API Key
            r'\bSK[0-9a-fA-F]{32}\b',                       # Twilio API Key
            r'\bAC[0-9a-fA-F]{32}\b',                       # Twilio Account SID
            r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',  # JWT
            r'sq0csp-[0-9A-Za-z_-]{43}',                   # Square OAuth secret
            r'xox[baprs]-[0-9A-Za-z_-]{10,48}',            # Slack Token
            r'Bearer\s+([A-Za-z0-9_\-\.~\/+=]{16,})',      # Space-separated Bearer token
            r'(?:bearer|token|api_?key|key|secret|password|passwd|auth)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.~\/+=]{12,})["\']?',
        ]
        for pat in patterns:
            m = re.search(pat, evidence, re.IGNORECASE)
            if m:
                # Return capture group if exists, else full match
                return m.group(1) if m.groups() else m.group(0)

        # 3. Fallback: line-based extraction strictly for credential-named assignments
        for line in evidence.splitlines():
            sep = ":" if ":" in line else ("=" if "=" in line else "")
            if sep:
                key_part, val_part = line.split(sep, 1)
                if not _FALLBACK_CRED_KEY_RE.search(key_part.strip()):
                    continue
                candidate = val_part.strip().strip('"\';,')
                if (
                    len(candidate) >= 12
                    and " " not in candidate
                    and not candidate.lower().startswith(("http://", "https://", "/", "./", "../"))
                ):
                    return candidate

        return ""
