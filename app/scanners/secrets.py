"""
Secret & leak scanner for WebRipper Recon.

Scans downloaded files for API keys, tokens, passwords, cloud credentials,
internal IPs, and other sensitive data exposure.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import time
from typing import List, Optional, Set, Tuple

from .base import BaseScanner
from ..models import Finding, ScanResult, Severity

# ---------------------------------------------------------------------------
# File extensions to scan
# ---------------------------------------------------------------------------

_TEXT_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".json", ".html", ".htm", ".css", ".xml", ".txt", ".yml", ".yaml",
    ".env", ".config", ".cfg", ".ini", ".properties", ".map", ".md",
    ".php", ".py", ".rb", ".java", ".go", ".rs", ".sh", ".bat", ".ps1",
    ".sql", ".graphql", ".gql", ".toml",
    ".bak", ".conf", ".log", ".pem", ".key", ".crt",
)

# Max file size to scan (500 KB for minified, 2 MB for others)
_MAX_MINIFIED_SIZE = 500_000
_MAX_FILE_SIZE = 2_000_000

# ---------------------------------------------------------------------------
# False-positive values for password/secret patterns
# ---------------------------------------------------------------------------

_PASSWORD_FP_VALUES = {
    # Validation & form keywords
    "required", "optional", "true", "false", "null", "undefined", "none",
    "password", "your_password", "your-password", "yourpassword",
    "placeholder", "enter password", "enter_password",
    "change_me", "changeme", "change-me",
    # Common defaults & examples
    "example", "test", "demo", "admin", "root", "user",
    "password123", "1234", "12345", "123456",
    "xxxx", "****", "string", "text", "value",
    # Schema / type keywords
    "string", "number", "boolean", "object", "array", "integer",
    "type", "format", "minlength", "maxlength", "pattern",
    # Variable references (not actual values)
    "process.env", "os.environ", "env.", "config.",
}

# Context patterns that indicate form validation, not hardcoded creds
_PASSWORD_FP_CONTEXT = re.compile(
    r"""(?:validate|rules|validator|required|minlength|maxlength|"""
    r"""pattern|schema|propTypes|yup\.|zod\.|\.validate|"""
    r"""\.required|form\.|\$\(|jQuery|angular|v-model|ng-model|"""
    r"""placeholder|label|aria-|type\s*:|htmlFor)""",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Pattern definitions: (name, regex, severity, remediation)
# ---------------------------------------------------------------------------

def _build_patterns() -> List[Tuple[str, re.Pattern, Severity, str]]:
    """Build compiled regex patterns for secret detection."""
    _rotate = "Rotate this key immediately. Move to environment variables or a secrets manager."
    _remove = "Remove hardcoded credentials. Use environment variables or a vault."
    _internal = "Internal network addresses should not be exposed in client-side code."

    return [
        # --- API Keys (CRITICAL) ---
        ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), Severity.CRITICAL, _rotate),
        ("AWS Temporary Access Key", re.compile(r"\bASIA[0-9A-Z]{16}\b"), Severity.HIGH, _rotate),
        ("AWS Secret Key", re.compile(r"(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|aws_secret)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})", re.IGNORECASE), Severity.CRITICAL, _rotate),
        ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), Severity.CRITICAL, _rotate),
        ("Google OAuth Client", re.compile(r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"), Severity.INFO, _rotate),
        ("Firebase URL", re.compile(r"[a-z0-9-]+\.firebaseio\.com"), Severity.MEDIUM, "Verify Firebase security rules are properly configured."),
        ("Stripe Live Secret Key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), Severity.CRITICAL, _rotate),
        ("Stripe Live Publishable Key", re.compile(r"pk_live_[0-9a-zA-Z]{24,}"), Severity.LOW, "Publishable key is intended to be public, but verify it's expected here."),
        ("GitHub Token", re.compile(r"gh[ps]_[0-9a-zA-Z]{36,}"), Severity.CRITICAL, _rotate),
        ("GitHub PAT", re.compile(r"github_pat_[0-9a-zA-Z_]{20,}"), Severity.CRITICAL, _rotate),
        ("GitLab Token", re.compile(r"glpat-[0-9a-zA-Z\-]{20,}"), Severity.CRITICAL, _rotate),
        ("Slack Token", re.compile(r"xox[bprs]-[0-9a-zA-Z\-]{10,}"), Severity.CRITICAL, _rotate),
        ("Slack Webhook", re.compile(r"hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{24}"), Severity.HIGH, _rotate),
        ("Twilio Account SID", re.compile(r"\bAC[0-9a-f]{32}\b"), Severity.HIGH, _rotate),
        ("Twilio API Key", re.compile(r"\bSK[0-9a-f]{32}\b"), Severity.CRITICAL, _rotate),
        ("SendGrid API Key", re.compile(r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}"), Severity.CRITICAL, _rotate),
        ("Mailgun API Key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"), Severity.CRITICAL, _rotate),
        ("NPM Token", re.compile(r"npm_[0-9a-zA-Z]{36}"), Severity.CRITICAL, _rotate),
        ("PyPI Token", re.compile(r"pypi-[0-9a-zA-Z\-_]{50,}"), Severity.CRITICAL, _rotate),

        # --- Tokens & Auth (HIGH) ---
        ("JSON Web Token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"), Severity.HIGH, "JWTs in source code may contain sensitive claims. Verify token handling."),
        ("Bearer Token", re.compile(r"[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,}=*"), Severity.HIGH, _remove),
        ("Basic Auth", re.compile(r"(?:[Aa]uthorization\s*[:=]\s*['\"]?)?[Bb]asic\s+([A-Za-z0-9+/]{8,}={0,2})(?!\w)"), Severity.HIGH, "Basic auth credentials are base64-encoded and easily decoded."),
        ("Authorization Header", re.compile(r"""['"]?[Aa]uthorization['"]?\s*[:=]\s*['"](?:Bearer|Basic|Token)\s"""), Severity.HIGH, _remove),
        ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL, "Private keys must never be in client-side code. Revoke and regenerate immediately."),

        # --- Passwords, API Keys, Tokens & Secrets (HIGH) — filtered for false positives ---
        ("Hardcoded API Key", re.compile(r"""(?<![a-zA-Z])(?:api_key|apikey|api-key|x-api-key|access_key|client_key)\s*['"]?\s*[:=]\s*(?P<q>['"])(?P<val>(?:(?!(?P=q)).){4,})(?P=q)""", re.IGNORECASE), Severity.HIGH, _rotate),
        ("Hardcoded Auth Token", re.compile(r"""(?<![a-zA-Z])(?:auth_token|access_token|refresh_token|bearer_token)\s*['"]?\s*[:=]\s*(?P<q>['"])(?P<val>(?:(?!(?P=q)).){4,})(?P=q)""", re.IGNORECASE), Severity.HIGH, _rotate),
        ("Hardcoded Password", re.compile(r"""(?<![a-zA-Z])(?:password|passwd|pwd|pass|secret)\s*['"]?\s*[:=]\s*(?P<q>['"])(?P<val>(?:(?!(?P=q)).){4,})(?P=q)""", re.IGNORECASE), Severity.HIGH, _remove),
        ("Database Connection String", re.compile(r"(?:mysql|postgres|postgresql|mongodb|mongodb\+srv|redis|amqp|mssql)://[^\s'\"]+", re.IGNORECASE), Severity.CRITICAL, _remove),
        ("Database URL Variable", re.compile(r"""(?:DATABASE_URL|DB_URL|REDIS_URL|MONGO_URI|MONGODB_URI)\s*[:=]\s*['"][^'"]+""", re.IGNORECASE), Severity.HIGH, _remove),

        # --- Cloud & Infrastructure (MEDIUM-HIGH) ---
        ("AWS S3 Bucket", re.compile(r"[a-z0-9.-]+\.s3\.amazonaws\.com"), Severity.MEDIUM, "Verify S3 bucket permissions. Ensure no sensitive data is publicly accessible."),
        ("S3 Protocol URL", re.compile(r"s3://[a-z0-9.-]+"), Severity.MEDIUM, "Verify S3 bucket permissions."),
        ("Azure Connection String", re.compile(r"DefaultEndpointsProtocol=https;AccountName=[a-zA-Z0-9]+"), Severity.HIGH, _remove),
        ("Azure SAS Token", re.compile(r"(?:[?&]|^)sv=20\d{2}-\d{2}-\d{2}[^\s'\"<>]*sig=[A-Za-z0-9%+/=_-]{10,}", re.IGNORECASE), Severity.HIGH, _rotate),
        ("GCP Service Account", re.compile(r"[0-9]+-[a-z0-9]+@[a-z]+\.iam\.gserviceaccount\.com"), Severity.MEDIUM, "Service account emails should not be exposed in client-side code."),
        ("GCP Storage Bucket", re.compile(r"https?://storage\.googleapis\.com/[a-z0-9._-]+", re.IGNORECASE), Severity.MEDIUM, "Verify GCS bucket IAM policies and enforce public access prevention."),

        # --- Information Leakage (MEDIUM/LOW) ---
        ("Internal IP Address", re.compile(r"(?<![0-9])(?:10\.[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9])"), Severity.LOW, _internal),
        ("Internal/Staging URL", re.compile(r"(?<![a-z0-9.\-])(?:staging|internal|dev|test|local|debug|preprod)\.[a-z0-9.-]+\.[a-z]{2,}", re.IGNORECASE), Severity.MEDIUM, "Internal URLs should not be exposed in production code."),
        ("Debug Mode Enabled", re.compile(r"""(?:DEBUG|DEVELOPMENT|DEV_MODE)\s*[:=]\s*(?:true|True|1|['"]true['"])"""), Severity.MEDIUM, "Ensure debug mode is disabled in production."),
        ("TODO with Secret Reference", re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b.*\b(?:password|passwd|secret|key|apikey|api_key|token|credential|credentials)\b", re.IGNORECASE), Severity.LOW, "Review and address this TODO. Remove any sensitive references."),
    ]


# Exploit intelligence lookup per secret type
_EXPLOIT_INFO = {
    "AWS Access Key": {"exploit": "Attacker uses the key with AWS CLI: aws configure set aws_access_key_id AKIAXXXXXXX && aws s3 ls — lists all S3 buckets. Then: aws s3 cp s3://bucket/secrets.db . — downloads everything. Can also spin up crypto miners on EC2.", "impact": "Full AWS account compromise — data theft, resource hijacking, crypto mining, service disruption", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "AWS Temporary Access Key": {"exploit": "Combined with secret key and session token, grants temporary AWS STS/IAM role access until expiration.", "impact": "Temporary AWS account/role access and potential lateral movement", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "AWS Secret Key": {"exploit": "Combined with Access Key, gives full programmatic access to AWS. Attacker can read S3, query databases, create admin users, and exfiltrate all data.", "impact": "Complete AWS account takeover", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "Google API Key": {"exploit": "Attacker uses key to call Google APIs at your expense. Depending on enabled APIs: read Maps data, access Cloud resources, or run up massive billing charges.", "impact": "Unauthorized API usage, potential data access, billing fraud (charges can reach $10K+ overnight)", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Google OAuth Client": {"exploit": "Attacker creates phishing page using your OAuth client ID to trick users into authorizing their app, stealing OAuth tokens.", "impact": "OAuth phishing, user token theft", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~15 minutes"},
    "Firebase URL": {"exploit": "Attacker accesses Firebase REST API: curl https://PROJECT.firebaseio.com/.json — if rules are misconfigured, reads/writes entire database.", "impact": "Database read/write access if rules are open", "cwe": "CWE-284", "owasp": "A01:2021 Broken Access Control", "time_to_exploit": "~1 minute"},
    "Stripe Live Secret Key": {"exploit": "Attacker uses key to read all customers, charges, and payment methods: curl https://api.stripe.com/v1/customers -u sk_live_XXX: — can also issue refunds and create charges.", "impact": "Financial data theft, fraudulent charges/refunds, PCI compliance violation", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "GitHub Token": {"exploit": "Attacker clones private repos, reads org secrets, pushes malicious code: git clone https://TOKEN@github.com/org/private-repo. Can also create backdoor commits.", "impact": "Source code theft, supply chain attacks, secret extraction from CI/CD", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "GitHub PAT": {"exploit": "Same as GitHub Token — full API access to repos, issues, actions, and organization settings.", "impact": "Source code theft, CI/CD compromise", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "GitLab Token": {"exploit": "Attacker uses token for GitLab API: reads private repos, pipelines, CI/CD variables (which often contain more secrets).", "impact": "Source code theft, CI/CD secret extraction", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "Slack Token": {"exploit": "Attacker reads all accessible Slack channels, DMs, and files: curl -H 'Authorization: Bearer xoxb-XXX' https://slack.com/api/conversations.list. Can post messages as the bot.", "impact": "Internal communication exposure, social engineering, data exfiltration via Slack", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "Slack Webhook": {"exploit": "Attacker posts messages to your Slack channel: curl -X POST -d '{\"text\":\"PHISHING LINK\"}' WEBHOOK_URL. Can be used for social engineering or spreading malware.", "impact": "Social engineering via spoofed Slack messages", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Twilio Account SID": {"exploit": "Combined with auth token, attacker sends SMS/calls as your account, reads message logs, and runs up charges.", "impact": "SMS/voice abuse, billing fraud, message log access", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~5 minutes"},
    "Twilio API Key": {"exploit": "Full Twilio API access — send SMS, make calls, read logs, access recordings.", "impact": "Communication abuse, billing fraud", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "SendGrid API Key": {"exploit": "Attacker sends emails as your domain: curl -X POST https://api.sendgrid.com/v3/mail/send -H 'Authorization: Bearer SG.XXX'. Mass phishing from your trusted domain.", "impact": "Email spoofing from trusted domain, phishing, reputation damage", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "Mailgun API Key": {"exploit": "Same as SendGrid — send emails as your domain, read email logs, access stored messages.", "impact": "Email spoofing, phishing, email data theft", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "NPM Token": {"exploit": "Attacker publishes malicious version of your npm packages: npm publish --token=npm_XXX. Supply chain attack affecting all users who install/update.", "impact": "Supply chain attack — malicious code in all downstream projects", "cwe": "CWE-798", "owasp": "A08:2021 Software and Data Integrity Failures", "time_to_exploit": "~5 minutes"},
    "PyPI Token": {"exploit": "Same as NPM — publish backdoored Python packages.", "impact": "Supply chain attack via PyPI", "cwe": "CWE-798", "owasp": "A08:2021 Software and Data Integrity Failures", "time_to_exploit": "~5 minutes"},
    "JSON Web Token": {"exploit": "Attacker decodes JWT payload (base64) to read claims: user ID, role, email. If signing key is weak, attacker forges tokens with elevated privileges.", "impact": "Information disclosure, potential authentication bypass if key is cracked", "cwe": "CWE-312", "owasp": "A02:2021 Cryptographic Failures", "time_to_exploit": "~5 minutes to decode, ~1 hour to crack weak key"},
    "Bearer Token": {"exploit": "Attacker replays the token in API requests: curl -H 'Authorization: Bearer TOKEN' https://api.target.com/user — accesses the API as the token's owner.", "impact": "Authenticated API access as the token owner", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Basic Auth": {"exploit": "Attacker base64-decodes the credentials: echo 'ENCODED' | base64 -d — reveals username:password in plaintext. Then logs in directly.", "impact": "Direct credential exposure — immediate account access", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~30 seconds"},
    "Authorization Header": {"exploit": "Attacker extracts and replays the authorization header to access authenticated APIs.", "impact": "API authentication bypass", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Private Key": {"exploit": "Attacker uses the private key to: decrypt TLS traffic (if it's the server key), SSH into servers, sign code/commits, or impersonate the key owner in mutual TLS.", "impact": "Server impersonation, SSH access, code signing forgery, TLS decryption", "cwe": "CWE-321", "owasp": "A02:2021 Cryptographic Failures", "time_to_exploit": "~2 minutes"},
    "Hardcoded API Key": {"exploit": "Attacker extracts the hardcoded API key from client-side code and replays it against the target or third-party API to read/modify data or incur unauthorized usage.", "impact": "Unauthorized API access, potential data exposure or billing abuse", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Hardcoded Auth Token": {"exploit": "Attacker replays the hardcoded token in API requests to authenticate as the associated user or service account.", "impact": "Unauthorized authenticated API access", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Hardcoded Password": {"exploit": "Attacker uses the credential to log in directly to the application, database, or service. Credentials are often reused across environments.", "impact": "Direct access to authenticated systems", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "Database Connection String": {"exploit": "Attacker connects directly to the database using the full connection string (host, port, user, password). Dumps all tables: mysqldump -h HOST -u USER -pPASS dbname > dump.sql", "impact": "Complete database access — read/modify/delete all data", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "Database URL Variable": {"exploit": "Contains database credentials in URL format. Attacker parses the URL and connects with native client.", "impact": "Database compromise", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "AWS S3 Bucket": {"exploit": "Attacker checks bucket permissions: aws s3 ls s3://BUCKET --no-sign-request. If public, downloads all contents. Common finds: database backups, user uploads, logs with PII.", "impact": "Data exposure if bucket is misconfigured", "cwe": "CWE-200", "owasp": "A01:2021 Broken Access Control", "time_to_exploit": "~1 minute"},
    "S3 Protocol URL": {"exploit": "Same as S3 Bucket — check for public access and enumerate contents.", "impact": "Data exposure", "cwe": "CWE-200", "owasp": "A01:2021 Broken Access Control", "time_to_exploit": "~1 minute"},
    "Azure Connection String": {"exploit": "Attacker uses Azure Storage Explorer or CLI with the connection string to access blobs, tables, and queues.", "impact": "Azure Storage data theft", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~2 minutes"},
    "Azure SAS Token": {"exploit": "Attacker replays the SAS URL/token to read, list, or modify Azure Storage resources within the granted permissions and expiry window.", "impact": "Unauthorized Azure Storage access", "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures", "time_to_exploit": "~1 minute"},
    "GCP Service Account": {"exploit": "Attacker targets this service account for privilege escalation within GCP. May craft requests impersonating the SA.", "impact": "GCP resource enumeration, potential privilege escalation", "cwe": "CWE-200", "owasp": "A01:2021 Broken Access Control", "time_to_exploit": "~10 minutes"},
    "GCP Storage Bucket": {"exploit": "Attacker checks bucket permissions for anonymous object listing or retrieval.", "impact": "Data exposure if bucket is misconfigured", "cwe": "CWE-200", "owasp": "A01:2021 Broken Access Control", "time_to_exploit": "~1 minute"},
    "Internal IP Address": {"exploit": "Reveals internal network topology. Attacker maps the network structure and targets internal services via SSRF or after gaining foothold.", "impact": "Network reconnaissance, SSRF targeting", "cwe": "CWE-200", "owasp": "A05:2021 Security Misconfiguration", "time_to_exploit": "Varies"},
    "Internal/Staging URL": {"exploit": "Attacker accesses staging/dev environment which typically has: weaker auth, debug mode, test credentials (admin/admin), verbose errors revealing stack traces.", "impact": "Access to less-secured environments, potential pivot to production", "cwe": "CWE-200", "owasp": "A05:2021 Security Misconfiguration", "time_to_exploit": "~5 minutes"},
    "Debug Mode Enabled": {"exploit": "Debug mode exposes: stack traces with source paths, environment variables, SQL queries, and sometimes an interactive debugger (Django, Flask debug console = RCE).", "impact": "Information disclosure, potential RCE via debug console", "cwe": "CWE-215", "owasp": "A05:2021 Security Misconfiguration", "time_to_exploit": "~2 minutes if debug console is exposed"},
    "TODO with Secret Reference": {"exploit": "Indicates developers are aware of a credential issue but haven't fixed it. May point to temporary hardcoded values still in use.", "impact": "Potential credential exposure in referenced code", "cwe": "CWE-615", "owasp": "A05:2021 Security Misconfiguration", "time_to_exploit": "Varies"},
    "Email Address Exposed": {"exploit": "Attacker uses exposed emails for: targeted phishing/spear-phishing, credential stuffing (check if email/password combos exist in breach databases), social engineering.", "impact": "Phishing, credential stuffing, social engineering", "cwe": "CWE-200", "owasp": "A01:2021 Broken Access Control", "time_to_exploit": "~5 minutes to craft phishing email"},
    "Stripe Live Publishable Key": {"exploit": "Publishable key is meant to be public but confirms Stripe integration. Attacker knows to look for payment-related vulnerabilities.", "impact": "Low — key is designed to be public", "cwe": "", "owasp": "", "time_to_exploit": "N/A"},
}


PATTERNS = _build_patterns()

# Email pattern (handled separately due to false-positive filtering)
_RE_EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_EMAIL_FP_DOMAINS = {
    "example.com", "example.org", "example.net", "test.com", "localhost",
    "placeholder.com", "email.com", "domain.com", "yoursite.com",
    "yourdomain.com", "sentry.io", "w3.org", "schema.org",
    "jquery.com", "google.com", "github.com", "wordpress.org",
    "wix.com", "squarespace.com", "mozilla.org",
}
_EMAIL_FP_PATTERNS = re.compile(
    r"^(?:noreply|no-reply|mailer-daemon|postmaster|webmaster|user|test|foo|bar)@"
    r"|^root@localhost$|^admin@example|^name@domain",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_EXAMPLE_CREDENTIAL_PATTERNS = [
    re.compile(r"AKIAIOSFODNN7EXAMPLE", re.IGNORECASE),
    re.compile(r"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    re.compile(r"AIzaSyDummyKeyForTesting"),
    re.compile(r"\bgh[ps]_x{20,}\b", re.IGNORECASE),
    re.compile(r"sk_test_" "4eC39HqLyjWDarjtT1zdp7dc"),
    re.compile(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJzdWIiOiIxMjM0NTY3ODkw"),
]


def _is_example_credential(evidence: str) -> bool:
    """Check if matched secret is a known documentation or sample credential."""
    for pat in _EXAMPLE_CREDENTIAL_PATTERNS:
        if pat.search(evidence):
            return True
    return False


def _is_valid_basic_auth(b64_token: str) -> bool:
    """Validate that a Basic Auth token decodes to printable user:password."""
    if not b64_token:
        return False
    padded = b64_token + ("=" * ((4 - len(b64_token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    if ":" not in decoded:
        return False
    user, _pwd = decoded.split(":", 1)
    if not user:
        return False
    return all(32 <= ord(ch) <= 126 for ch in decoded)


def _is_binary(filepath: str) -> bool:
    """Check if a file appears to be binary."""
    try:
        with open(filepath, "rb") as f:
            chunk = f.read(512)
            return b"\x00" in chunk
    except (OSError, IOError):
        return True


def _is_minified(filepath: str) -> bool:
    """Check if a JS/CSS asset appears to be minified (long lines)."""
    clean_name = re.sub(r"__[0-9a-f]+$", "", os.path.basename(filepath).lower())
    if not clean_name.endswith((".js", ".mjs", ".cjs", ".css")):
        return False
    try:
        lines: List[str] = []
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for _ in range(10):
                line = f.readline()
                if not line:
                    break
                lines.append(line)
        if not lines:
            return False
        max_len = max(len(l) for l in lines)
        avg_len = sum(len(l) for l in lines) / len(lines)
        return max_len > 5000 or avg_len > 1000
    except (OSError, IOError):
        return False


def _is_password_false_positive(
    match_text: str,
    full_line: str,
    captured_value: Optional[str] = None,
    match_span: Optional[Tuple[int, int]] = None,
) -> bool:
    """Check if a password/secret match is a false positive."""
    if captured_value is not None:
        value = captured_value
    else:
        m = re.search(r"""(['"])((?:(?!\1).)+)\1""", match_text)
        value = m.group(2) if m else match_text

    # Check against known false positive values
    if value.lower().strip() in _PASSWORD_FP_VALUES:
        return True

    # Variable reference, not a literal
    if value.startswith(("process.env", "os.environ", "config.", "env.", "${", "{{", "<%")):
        return True

    # Check narrow ±120 char window around the match for form validation context
    if match_span is not None:
        win_start = max(0, match_span[0] - 120)
        win_end = min(len(full_line), match_span[1] + 120)
        context_window = full_line[win_start:win_end]
    else:
        idx = full_line.find(match_text) if match_text else -1
        if idx >= 0:
            win_start = max(0, idx - 120)
            win_end = min(len(full_line), idx + len(match_text) + 120)
            context_window = full_line[win_start:win_end]
        else:
            context_window = full_line[:240]

    if _PASSWORD_FP_CONTEXT.search(context_window):
        return True
    _val = match_text.split(":", 1)[-1].strip().strip("'\"") if match_text else ""
    if _val.endswith("?") and " " in _val:
        return True
    if len(_val.split()) >= 4:
        return True

    return False


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

_GENERIC_CRED_PATTERNS = frozenset({
    "Hardcoded Password",
    "Hardcoded API Key",
    "Hardcoded Auth Token",
})
_NON_SECRET_PATTERNS = frozenset({
    "Internal IP Address",
    "Internal/Staging URL",
    "Debug Mode Enabled",
    "TODO with Secret Reference",
    "AWS S3 Bucket",
    "S3 Protocol URL",
    "Firebase URL",
    "GCP Service Account",
    "GCP Storage Bucket",
    "Authorization Header",
    "Stripe Live Publishable Key",
    "Google OAuth Client",
})
_NON_EMAIL_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".js", ".mjs", ".css", ".map",
)

# Google API keys (AIza...) are routinely public by design in browser
# code: Maps JavaScript, Places, Firebase web config and reCAPTCHA
# keys are shipped to every visitor and are meant to be locked down
# with HTTP-referrer + API restrictions, not secrecy. A browser-context
# key is therefore INFO (verify restrictions), never CRITICAL/VERIFIED,
# unless unrestricted use is separately proven. The same key in a
# server-side config/.env file keeps full severity.
_BROWSER_EXTS = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".html", ".htm", ".css", ".map",
)
_SERVER_EXTS = (
    ".env", ".pem", ".key", ".crt", ".config", ".cfg", ".ini",
    ".properties", ".yml", ".yaml", ".toml", ".php", ".py", ".rb",
    ".java", ".go", ".rs", ".sh", ".bat", ".ps1", ".sql", ".bak",
    ".conf", ".log",
)
_BROWSER_GOOGLE_CONTEXT = re.compile(
    r"maps\.googleapis|googleapis\.com/maps|maps\.google|google\.maps"
    r"|\bgapi\.|firebase|recaptcha|youtube[^\"']*iframe"
    r"|places[^\"']*autocomplete",
    re.IGNORECASE,
)
_BROWSER_GOOGLE_REMEDIATION = (
    "Browser Google API keys (Maps/Places/Firebase/reCAPTCHA) are "
    "public by design. Verify HTTP-referrer and API restrictions in "
    "Google Cloud Console; only an unrestricted or server-side key "
    "needs rotation."
)


def _path_extension(value: str) -> str:
    clean = (value or "").split("#", 1)[0].split("?", 1)[0]
    clean = re.sub(r"__[0-9a-f]+$", "", clean.lower())
    return os.path.splitext(clean)[1]


def is_browser_context(filepath: str, url: str, line: str = "") -> bool:
    """True when content is shipped to browsers (JS/HTML/CSS/maps).

    Server-side config/source extensions are never browser context;
    ambiguous containers (JSON/text/XML) count as browser context only
    with an explicit browser-API marker on the line.
    """
    exts = {_path_extension(url), _path_extension(filepath)}
    if exts & set(_SERVER_EXTS):
        return False
    if exts & set(_BROWSER_EXTS):
        return True
    return bool(line and _BROWSER_GOOGLE_CONTEXT.search(line))


class SecretScanner(BaseScanner):
    """Scans downloaded files for leaked secrets and sensitive data."""

    @property
    def name(self) -> str:
        return "secrets"

    @property
    def description(self) -> str:
        return "Scans for leaked API keys, tokens, passwords, and sensitive data"

    def scan(self) -> ScanResult:
        """Scan all downloaded text files for secret patterns."""
        start = time.time()
        self._seen_emails: Set[str] = set()
        self._dedup_first: dict = {}
        self._dedup_urls: dict = {}
        files = self._get_scannable_files()
        self._log(f"Scanning {len(files)} files for secrets...")

        for file_result in files:
            self._scan_file(file_result.local_path, file_result.url)

        self._log(f"Secret scan complete: {len(self._findings)} findings")
        return self._build_result(
            start,
            files_scanned=len(files),
            patterns_checked=len(PATTERNS),
        )

    def _get_scannable_files(self) -> list:
        """Get files suitable for secret scanning."""
        results = []
        for f in self._report.files:
            if f.error or not f.local_path:
                continue
            if not os.path.isfile(f.local_path):
                continue
            base_name = os.path.basename(f.local_path).lower()
            clean_name = re.sub(r"__[0-9a-f]+$", "", base_name)
            ct = getattr(f, "content_type", "").lower()
            is_text_ext = any(clean_name.endswith(ext) for ext in _TEXT_EXTENSIONS)
            is_text_ct = any(t in ct for t in ("text/", "html", "javascript", "json", "xml"))
            has_no_ext = "." not in base_name
            if not (is_text_ext or is_text_ct or has_no_ext):
                continue
            try:
                size = os.path.getsize(f.local_path)
            except (OSError, IOError):
                continue
            if size > _MAX_FILE_SIZE:
                continue
            if size > _MAX_MINIFIED_SIZE and _is_minified(f.local_path):
                continue
            if _is_binary(f.local_path):
                continue
            results.append(f)
        return results

    def _add_deduped_finding(self, finding: Finding) -> None:
        """Emit *finding* unless an identical one was already emitted.

        The same inline script / shared bundle is served on every
        crawled page, so identical title+evidence (same secret value,
        same OAuth client id) repeated per page is one finding. The
        representative keeps the occurrence count and a sample of
        affected URLs. Severity is part of the key so a browser-context
        INFO Google key never absorbs the same key leaked from a
        server config at CRITICAL (or vice versa).
        """
        first_map = getattr(self, "_dedup_first", None)
        if first_map is None:
            first_map = self._dedup_first = {}
            self._dedup_urls = {}
        evidence_norm = re.sub(r"\s+", " ", finding.evidence or "").strip()
        key = (
            finding.title,
            finding.severity.value,
            hashlib.sha256(evidence_norm.encode("utf-8", "ignore")).hexdigest(),
        )
        page_url = (finding.url or "").split("#", 1)[0]
        rep = first_map.get(key)
        if rep is None:
            first_map[key] = finding
            self._dedup_urls[key] = {page_url} if page_url else set()
            self._add_finding(finding)
            return
        rep.metadata["occurrences"] = int(rep.metadata.get("occurrences", 1)) + 1
        urls = self._dedup_urls.setdefault(key, set())
        if page_url:
            urls.add(page_url)
        rep.metadata["affected_count"] = len(urls)
        rep.metadata["affected_urls"] = sorted(urls)[:10]

    def _scan_file(self, filepath: str, url: str) -> None:
        """Scan a single file for secret patterns."""
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line_num, line in enumerate(f, 1):
                    self._check_line(line, filepath, url, line_num)
        except (OSError, IOError):
            pass

    def _check_line(self, line: str, filepath: str, url: str, line_num: int) -> None:
        """Check a single line against all patterns."""
        claimed_spans: List[Tuple[int, int]] = []
        seen_emails = getattr(self, "_seen_emails", None)
        if seen_emails is None:
            seen_emails = set()
            self._seen_emails = seen_emails

        for pattern_name, regex, severity, remediation in PATTERNS:
            for match in regex.finditer(line):
                evidence = match.group(0).strip()
                m_start, m_end = match.span()

                if pattern_name == "Basic Auth":
                    if not _is_valid_basic_auth(match.group(1)):
                        continue

                # Avoid emitting generic credential findings on top of specific credentials (e.g. AWS Secret Key)
                if pattern_name in _GENERIC_CRED_PATTERNS:
                    if any(not (m_end <= cs or m_start >= ce) for cs, ce in claimed_spans):
                        continue

                # Check if this is a known documentation / example key
                if _is_example_credential(evidence):
                    claimed_spans.append((m_start, m_end))
                    self._add_deduped_finding(Finding(
                        severity=Severity.INFO,
                        category="secrets",
                        title=f"Example / Documentation Credential: {pattern_name}",
                        description=f"Public example or documentation credential pattern detected: {pattern_name}. This is recognized as non-functional documentation sample data.",
                        evidence=evidence,
                        file_path=filepath,
                        line_number=line_num,
                        url=url,
                        remediation="Verify this is documentation sample code and not an active production key.",
                        confidence="INFO",
                        metadata={"example_credential": True},
                    ))
                    continue

                # Apply false-positive filtering for generic password/key/token assignment patterns
                if pattern_name in _GENERIC_CRED_PATTERNS:
                    captured_val = match.group("val")
                    if _is_password_false_positive(
                        evidence,
                        line,
                        captured_value=captured_val,
                        match_span=(m_start, m_end),
                    ):
                        continue

                claimed_spans.append((m_start, m_end))

                # Show the full surrounding line as context (trimmed)
                context_line = line.strip()
                if len(context_line) > 300:
                    # Show around the match
                    start = max(0, m_start - 50)
                    end = min(len(line), m_end + 50)
                    context_line = "..." + line[start:end].strip() + "..."

                ei = _EXPLOIT_INFO.get(pattern_name, {})
                finding_meta = {
                    "pattern_name": pattern_name,
                    "context": context_line,
                    "exploit": ei.get("exploit", ""),
                    "impact": ei.get("impact", ""),
                    "cwe": ei.get("cwe", ""),
                    "owasp": ei.get("owasp", ""),
                    "time_to_exploit": ei.get("time_to_exploit", ""),
                }
                # Browser-context Google API keys are public by
                # design (Maps/Firebase/reCAPTCHA): INFO, verify
                # restrictions -- not a CRITICAL secret leak. Only
                # separately proven unrestricted use raises this.
                browser_google = (
                    pattern_name == "Google API Key"
                    and is_browser_context(filepath, url, line)
                )
                eff_severity = severity
                eff_remediation = remediation
                description = (
                    f"{pattern_name} found in {os.path.basename(filepath)}"
                )
                if browser_google:
                    eff_severity = Severity.INFO
                    eff_remediation = _BROWSER_GOOGLE_REMEDIATION
                    description += (
                        " (browser context: public-by-design key, "
                        "verify referrer/API restrictions)"
                    )
                    finding_meta.update({
                        "browser_context": True,
                        "public_by_design": "likely",
                        "restriction_check_required": True,
                        "exploit": (
                            "Key is shipped to every browser visitor by "
                            "design. Abuse is only possible if the key "
                            "lacks HTTP-referrer/API restrictions, which "
                            "must be proven separately."
                        ),
                        "impact": (
                            "None if restricted to the site's referrers "
                            "and intended APIs; quota/billing abuse if "
                            "unrestricted."
                        ),
                        "time_to_exploit": "N/A unless unrestricted",
                    })
                if pattern_name not in _NON_SECRET_PATTERNS and not browser_google:
                    secret_val = ""
                    if pattern_name in ("AWS Secret Key", "Basic Auth"):
                        secret_val = (match.group(1) or "").strip()
                    elif pattern_name in _GENERIC_CRED_PATTERNS:
                        secret_val = (match.group("val") or "").strip()
                    elif pattern_name == "Bearer Token":
                        parts = evidence.split(None, 1)
                        secret_val = parts[1].strip() if len(parts) > 1 else evidence
                    elif pattern_name == "Database URL Variable":
                        if "=" in evidence:
                            secret_val = evidence.split("=", 1)[1].strip().strip("\"'")
                        elif ":" in evidence:
                            secret_val = evidence.split(":", 1)[1].strip().strip("\"'")
                        else:
                            secret_val = evidence
                    else:
                        secret_val = evidence
                    if secret_val:
                        finding_meta["secret"] = secret_val

                self._add_deduped_finding(Finding(
                    severity=eff_severity,
                    category="secrets",
                    title=pattern_name,
                    description=description,
                    evidence=evidence,
                    file_path=filepath,
                    line_number=line_num,
                    url=url,
                    remediation=eff_remediation,
                    metadata=finding_meta,
                ))

        # Email addresses (separate handling for false-positive filtering)
        if "@" not in line:
            return
        for match in _RE_EMAIL.finditer(line):
            email = match.group(0).strip(".")
            email_lower = email.lower()
            if email_lower.endswith(_NON_EMAIL_EXTS):
                continue
            domain = email_lower.split("@")[1]
            if domain in _EMAIL_FP_DOMAINS:
                continue
            if _EMAIL_FP_PATTERNS.search(email_lower):
                continue
            seen_emails.add(email_lower)

            ei = _EXPLOIT_INFO.get("Email Address Exposed", {})
            self._add_deduped_finding(Finding(
                severity=Severity.INFO,
                category="emails",
                title="Email Address Exposed",
                description=f"Email address found in {os.path.basename(filepath)}",
                evidence=email,
                file_path=filepath,
                line_number=line_num,
                url=url,
                confidence="INFO",
                remediation="Review whether this email should be exposed in client-side code.",
                metadata={
                    "exploit": ei.get("exploit", ""),
                    "impact": ei.get("impact", ""),
                    "cwe": ei.get("cwe", ""),
                    "owasp": ei.get("owasp", ""),
                    "time_to_exploit": ei.get("time_to_exploit", ""),
                },
            ))
