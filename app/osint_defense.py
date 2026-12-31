"""Social-engineering / OSINT *defense* lane over operator-provided data.

Defensive only.  Everything here analyses artifacts the operator already
has -- a provided web-root/file listing, saved page HTML, a candidate
domain list, provided DNS records, provided documents/text -- to surface
exposure and impersonation risk.  Nothing is fetched, probed, generated
for deception, harvested, or sent anywhere; no third party is contacted.
There is deliberately no phishing-content generation, no credential
collection, and no lookalike-domain registration/lookup capability:
candidates and records must be supplied by the operator.

Findings are tiered ``observed`` and never ``VERIFIED``: provided data
alone cannot prove a live impersonation site, a deliverable spoof, or a
compromise.  Evidence is redacted/bounded (email local parts masked,
bot/webhook tokens and secrets never reproduced, employee names /
codenames / internal hostnames aggregated rather than reproduced) and
inputs are size/count bounded.
"""

from __future__ import annotations

import base64
import functools
import json
import os
import re
import time
import unicodedata
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .forensics import redact_text
from .models import Finding, ScanResult, Severity

MAX_FILES = 200
MAX_FILE_BYTES = 5_000_000
MAX_FINDINGS = 1000
MAX_CANDIDATES = 5000
MAX_OWNED = 100
MAX_LISTING_ENTRIES = 20000
MAX_PAGES = 200
MAX_PAGE_CHARS = 2_000_000
MAX_TEXT_CHARS = 2_000_000
MAX_RECORDS = 5000
EVIDENCE_CHARS = 240

TIER = "observed"
CATEGORY = "osint_defense"

_REMEDIATION = {
    "kit": "Quarantine and forensically review the provided web root; "
           "remove unknown kit/harvest artifacts, rotate any credentials "
           "that may have transited it, and hunt for the same indicators "
           "across other properties.",
    "domain": "Confirm ownership/registration status through your normal "
              "brand-protection channel, add the name to monitoring and "
              "blocklists, and pursue registrar/host takedown if it is "
              "impersonating you.",
    "mail": "Fix the published mail-authentication policy and re-check "
            "with aggregate reports before tightening further.",
    "exposure": "Reduce public/internal exposure of people, structure and "
                "internal naming; assume anything provided here is "
                "available to a social engineer and brief the exposed "
                "roles accordingly.",
}


def _finding(sev: Severity, kind: str, title: str, description: str, *,
             evidence: str = "", confidence: str = "LIKELY",
             file_path: str = "", remediation: str = "",
             **meta: Any) -> Finding:
    if confidence == "VERIFIED":      # provided data alone never verifies
        confidence = "LIKELY"
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind}
    metadata.update(_clean_meta(meta))
    return Finding(severity=sev, category=CATEGORY, title=title[:200],
                   description=description[:600],
                   evidence=redact_text(evidence, 400),
                   file_path=file_path[:300], confidence=confidence,
                   metadata=metadata, tier=TIER,
                   remediation=remediation or _REMEDIATION["exposure"])


def _clean_meta(value: Any, _depth: int = 0) -> Any:
    """Bound/redact metadata recursively (strings through redact_text)."""
    if _depth > 32:
        return "[truncated]"
    if isinstance(value, dict):
        return {str(k)[:80]: _clean_meta(v, _depth + 1)
                for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [_clean_meta(v, _depth + 1) for v in list(value)[:50]]
    if isinstance(value, str):
        return redact_text(value, 200)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value), 200)


def _str_list(value: Any, cap: int) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = re.split(r"[\s,;]+", value)
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [value]
    out: List[str] = []
    seen = set()
    for item in items:
        if isinstance(item, dict):
            item = item.get("domain") or item.get("name") or ""
        text = str(item or "").strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
        if len(out) >= cap:
            break
    return out


# --------------------------------------------------------------------------
# Domain normalisation / lookalikes
# --------------------------------------------------------------------------

# Visual skeleton: confusable characters folded to their Latin lookalike.
_HOMOGLYPHS = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w", "А": "a", "В": "b", "Е": "e",
    "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t",
    "Х": "x",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "μ": "u",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "Α": "a", "Β": "b", "Ε": "e", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m",
    "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Χ": "x", "Ζ": "z",
    # digits / symbols commonly substituted for letters
    "0": "o", "1": "l", "3": "e", "5": "s", "8": "b", "@": "a", "$": "s",
    "€": "e", "£": "l", "ı": "i", "ł": "l", "ø": "o", "đ": "d",
}
_KEYBOARD_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
_KEYWORDS = ("login", "logon", "signin", "sign-in", "secure", "security",
             "verify", "verification", "account", "accounts", "support",
             "helpdesk", "help", "update", "billing", "auth", "sso",
             "portal", "mail", "webmail", "password", "reset", "confirm",
             "service", "services", "online", "official", "alert")
_KEYWORDS_COMPACT = tuple(k.replace("-", "") for k in _KEYWORDS)


def normalize_domain(value: Any) -> str:
    """Lowercase host from a domain/URL-ish string (no lookup performed)."""
    return _normalize_domain_cached(str(value or ""))


@functools.lru_cache(maxsize=8192)
def _normalize_domain_cached(value: str) -> str:
    text = value.strip().strip("[]<>\"'").lower()
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    text = text.split("/")[0].split("?")[0].split("#")[0]
    text = text.rsplit("@", 1)[-1]
    if ":" in text:
        text = text.split(":")[0]
    return text.strip(". ")


@functools.lru_cache(maxsize=8192)
def decode_punycode(domain: str) -> str:
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


@functools.lru_cache(maxsize=8192)
def _skeleton(label: str) -> str:
    folded = "".join(_HOMOGLYPHS.get(ch, ch) for ch in label.lower())
    folded = unicodedata.normalize("NFKD", folded)
    folded = "".join(ch for ch in folded if not unicodedata.combining(ch))
    # multi-character visual confusions
    folded = folded.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return folded


@functools.lru_cache(maxsize=8192)
def _char_masks(text: str) -> Dict[str, int]:
    masks: Dict[str, int] = {}
    for i, ch in enumerate(text):
        masks[ch] = masks.get(ch, 0) | (1 << i)
    return masks


def _edit_distance(a: str, b: str, cap: int = 3) -> int:
    """Levenshtein distance, exact when <= cap, else cap+1.

    Bit-parallel Myers algorithm: O(len(a)) big-int ops instead of the
    O(len(a)*len(b)) DP table, which matters when scoring is
    owned-domains x candidates.
    """
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    if len(b) > len(a):
        a, b = b, a
    if not b:
        return len(a) if len(a) <= cap else cap + 1
    masks = _char_masks(b)
    width = (1 << len(b)) - 1
    pv = width
    mv = 0
    score = len(b)
    top = 1 << (len(b) - 1)
    for ca in a:
        eq = masks.get(ca, 0)
        xv = eq | mv
        xh = (((eq & pv) + pv) ^ pv) | eq
        ph = mv | ~(xh | pv)
        mh = pv & xh
        if ph & top:
            score += 1
        if mh & top:
            score -= 1
        ph = ((ph << 1) | 1) & width
        mh = (mh << 1) & width
        pv = mh | ~(xv | ph)
        mv = ph & xv
        pv &= width
        mv &= width
    return score if score <= cap else cap + 1


def _is_transposition(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    return (len(diff) == 2 and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])


def _keyboard_adjacent(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    if len(diff) != 1:
        return False
    i = diff[0]
    for row in _KEYBOARD_ROWS:
        if a[i] in row and b[i] in row and \
                abs(row.index(a[i]) - row.index(b[i])) == 1:
            return True
    return False


def _registrable(domain: str) -> Tuple[str, str, List[str]]:
    """(second-level label, tld, all labels); www stripped."""
    labels = [l for l in domain.split(".") if l]
    if labels and labels[0] == "www":
        labels = labels[1:]
    if len(labels) >= 2:
        return labels[-2], labels[-1], labels
    return (labels[0] if labels else ""), "", labels


def score_lookalike(owned: str, candidate: str) -> Dict[str, Any]:
    """Score one provided candidate against one owned domain (offline).

    Returns {owned, candidate, decoded, score 0-100, reasons[]}.  Exact
    owned names and their own subdomains score 0.
    """
    owned_n = normalize_domain(owned)
    cand_n = normalize_domain(candidate)
    result: Dict[str, Any] = {"owned": owned_n, "candidate": cand_n,
                              "decoded": decode_punycode(cand_n),
                              "score": 0, "reasons": []}
    if not owned_n or not cand_n:
        return result
    if cand_n == owned_n or cand_n.endswith("." + owned_n):
        result["reasons"] = ["owned domain or its subdomain"]
        return result

    decoded = result["decoded"]
    o_sld, o_tld, _ = _registrable(decode_punycode(owned_n))
    c_sld, c_tld, c_labels = _registrable(decoded)
    score = 0
    reasons: List[str] = []

    def bump(points: int, reason: str) -> None:
        nonlocal score
        score = max(score, points) if points >= 40 else score + points
        if reason not in reasons:
            reasons.append(reason)

    # owned name parked as a subdomain of someone else's domain
    if decoded.startswith(owned_n + ".") or \
            ("." + owned_n + ".") in ("." + decoded + "."):
        bump(95, "owned domain used as subdomain of candidate")
    elif o_sld and o_sld in c_labels[:-2]:
        bump(80, "brand label used as subdomain of candidate")

    puny = any(l.startswith("xn--") for l in cand_n.split("."))
    skeleton_equal = _skeleton(c_sld) == _skeleton(o_sld) and c_sld != o_sld
    if skeleton_equal:
        if puny:
            bump(92, "punycode homoglyph of owned brand label")
        elif any(ord(ch) > 127 for ch in c_sld):
            bump(92, "unicode homoglyph of owned brand label")
        else:
            bump(85, "visual skeleton matches owned brand label "
                     "(homoglyph-style substitution)")
    elif puny and _edit_distance(_skeleton(c_sld), _skeleton(o_sld)) <= 1:
        bump(75, "punycode label close to owned brand label")

    if c_sld == o_sld and c_tld != o_tld:
        if _is_transposition(c_tld, o_tld) or \
                _edit_distance(c_tld, o_tld) <= 2:
            bump(85, "tld transposition/typosquat of owned domain")
        else:
            bump(80, "tld swap: same brand label, different tld")

    # brand + keyword combosquat
    compact = c_sld.replace("-", "")
    if o_sld and c_sld != o_sld and o_sld in compact:
        rest = compact.replace(o_sld, "", 1)
        keyword = next((k for k in _KEYWORDS_COMPACT if k in rest), "")
        if keyword:
            bump(78, f"brand+keyword combosquat ({keyword})")
        elif rest:
            bump(62, "brand label embedded in candidate label")
    if o_sld and c_sld.replace("-", "") == o_sld and "-" in c_sld:
        bump(70, "hyphen insertion in brand label")

    # typosquats of the brand label
    if c_sld != o_sld and not skeleton_equal:
        dist = _edit_distance(c_sld, o_sld)
        if _is_transposition(c_sld, o_sld):
            bump(72, "transposition typosquat of brand label")
        elif dist == 1:
            if len(c_sld) < len(o_sld):
                bump(70, "missing character typosquat of brand label")
            elif len(c_sld) > len(o_sld):
                doubled = any(c_sld[i] == c_sld[i - 1]
                              for i in range(1, len(c_sld)))
                bump(72 if doubled else 70,
                     "extra/doubled character typosquat of brand label"
                     if doubled else
                     "extra character typosquat of brand label")
            elif _keyboard_adjacent(c_sld, o_sld):
                bump(74, "keyboard-adjacent substitution typosquat")
            else:
                bump(68, "single-character substitution typosquat")
        elif dist == 2 and len(o_sld) >= 6:
            bump(50, "edit-distance-2 typosquat of brand label")
        if _keyboard_adjacent(c_sld, o_sld) and \
                not any("keyboard" in r for r in reasons):
            reasons.append("keyboard-adjacent character difference")

    result["score"] = min(100, score)
    result["reasons"] = reasons
    return result


def analyze_lookalikes(owned_domains: Sequence[str],
                       candidates: Sequence[str]
                       ) -> Tuple[List[Finding], List[Dict[str, Any]]]:
    owned = [normalize_domain(d) for d in
             _str_list(list(owned_domains), MAX_OWNED)]
    owned = [d for d in owned if d]
    seen: set = set()
    scored: List[Dict[str, Any]] = []
    for cand in list(candidates or [])[:MAX_CANDIDATES]:
        cand_n = normalize_domain(cand)
        if not cand_n or cand_n in seen:
            continue
        seen.add(cand_n)
        best: Optional[Dict[str, Any]] = None
        for own in owned:
            hit = score_lookalike(own, cand_n)
            if best is None or hit["score"] > best["score"]:
                best = hit
        if best and best["score"] >= 40:
            scored.append(best)
    scored.sort(key=lambda s: (-s["score"], s["candidate"]))
    findings: List[Finding] = []
    for hit in scored[:MAX_FINDINGS]:
        sev = (Severity.HIGH if hit["score"] >= 80 else
               Severity.MEDIUM if hit["score"] >= 60 else Severity.LOW)
        findings.append(_finding(
            sev, "domain-lookalike",
            f"Lookalike domain candidate: {hit['candidate']} "
            f"(score {hit['score']})",
            f"Provided candidate {hit['candidate']} resembles owned "
            f"domain {hit['owned']}: {'; '.join(hit['reasons'])}. "
            "Registration, resolution and content were not checked "
            "(offline, provided data only).",
            evidence=f"candidate={hit['candidate']} owned={hit['owned']} "
                     f"decoded={hit['decoded']} score={hit['score']}",
            confidence="LIKELY" if hit["score"] >= 60 else "POSSIBLE",
            remediation=_REMEDIATION["domain"],
            candidate=hit["candidate"], owned=hit["owned"],
            decoded=hit["decoded"], score=hit["score"],
            reasons=hit["reasons"]))
    return findings, scored


# --------------------------------------------------------------------------
# Phishing-kit indicators (detection only)
# --------------------------------------------------------------------------

_BRANDS = ("paypal", "microsoft", "office365", "outlook", "google",
           "apple", "icloud", "amazon", "facebook", "instagram",
           "netflix", "chase", "wellsfargo", "bankofamerica", "binance",
           "coinbase", "steam", "discord", "telegram", "whatsapp",
           "linkedin", "dropbox", "adobe", "docusign")

_KIT_PATTERNS: List[Tuple[str, "re.Pattern[str]", Severity, str]] = [
    ("phishing-kit-fingerprint",
     re.compile(r"(?i)(?:^|[/_.\- ])(16shop|kr3pto|w3ll|xbalti|uadmin|"
                r"phish(?:ing)?[-_ ]?kit|scampage|evilginx|modlishka|"
                r"king[-_ ]?phish|zphisher|blackeye|shellphish|nexphisher|"
                r"mrphish|advphishing)(?:[/_.\- ]|$)"),
     Severity.HIGH, "known phishing-kit/tool name in provided listing"),
    ("credential-dump-file",
     re.compile(r"(?i)(?:^|/)(results?|victims?|credentials?|passwords?|"
                r"stolen|harvest(?:ed)?|loot|dumps?|logs?)[-_ ]?\d*"
                r"\.(txt|log|csv|json)$"),
     Severity.MEDIUM, "credential-dump-style file in web root listing"),
    ("harvest-script",
     re.compile(r"(?i)(?:^|/)(send|post|grabber|harvest\w*|exfil\w*|"
                r"telegram|antibot|anti[-_]?bot|blocker|checker|"
                r"save[-_]?creds?|collect)\.(php|asp|aspx|jsp|py|js)$"),
     Severity.MEDIUM, "harvest/exfil-style script name in web root listing"),
    ("brand-impersonation-path",
     re.compile(r"(?i)(?:^|[/_\-])(" + "|".join(_BRANDS) + r")"
                r"[-_/][^/]*(login|verify|secure|update|confirm|signin|"
                r"account)"),
     Severity.MEDIUM, "brand impersonation path in provided listing"),
    ("kit-archive",
     re.compile(r"(?i)(phish|scam|login[-_ ]?page|brand)[^/]*"
                r"\.(zip|rar|7z|tar|gz)$"),
     Severity.MEDIUM, "kit-style archive in provided listing"),
    ("exposed-sensitive-file",
     re.compile(r"(?i)(?:^|/)(?:\.git(?:/|$)|\.env(?:\.|$)|\.svn(?:/|$)|"
                r"id_rsa(?:\.pub)?$|wp-config\.php(?:\.bak|~)?$|"
                r"[^/]*(?:backup|dump)[^/]*\.(?:sql|zip|tar|gz|bak)$|"
                r"[^/]*\.sql(?:\.gz)?$)"),
     Severity.HIGH, "sensitive file exposed in provided listing"),
]


def _listing_paths(files: Any) -> List[str]:
    paths: List[str] = []
    for entry in list(files or [])[:MAX_LISTING_ENTRIES]:
        if isinstance(entry, dict):
            path = (entry.get("path") or entry.get("name") or
                    entry.get("file") or "")
        else:
            path = str(entry or "")
        path = path.strip().replace("\\", "/")[:500]
        if path:
            paths.append(path)
    return paths


def analyze_file_listing(files: Any, *,
                         owned_domains: Sequence[str] = ()
                         ) -> List[Finding]:
    """Phishing-kit indicators in a provided web-root/file listing."""
    paths = _listing_paths(files)
    brands = [n.split(".")[0] for n in
              (normalize_domain(d)
               for d in list(owned_domains or [])[:MAX_OWNED]) if n]
    findings: List[Finding] = []
    indicator_paths: set = set()
    indicator_kinds: set = set()
    for path in paths:
        for kind, pattern, sev, label in _KIT_PATTERNS:
            if pattern.search(path):
                if kind != "exposed-sensitive-file":
                    indicator_paths.add(path)
                    indicator_kinds.add(kind)
                findings.append(_finding(
                    sev, kind,
                    (f"Exposed sensitive file in listing: {path}"
                     if kind == "exposed-sensitive-file"
                     else f"Phishing-kit indicator: {path}"),
                    f"Provided listing entry matches {label}. Detection "
                    "only; file contents were not executed or fetched.",
                    evidence=path, file_path=path,
                    confidence="LIKELY" if sev == Severity.HIGH
                    else "POSSIBLE",
                    remediation=_REMEDIATION["kit"], indicator=label))
                break
        else:
            low = path.lower()
            for brand in brands:
                if brand and len(brand) >= 3 and brand in low and \
                        any(k in low for k in ("login", "verify", "secure",
                                               "signin")) and \
                        not low.endswith((".css", ".png", ".jpg", ".svg")):
                    indicator_paths.add(path)
                    indicator_kinds.add("brand-impersonation-path")
                    findings.append(_finding(
                        Severity.MEDIUM, "brand-impersonation-path",
                        f"Owned-brand impersonation path: {path}",
                        "Provided listing path combines the owned brand "
                        "label with a credential-page keyword.",
                        evidence=path, file_path=path,
                        confidence="POSSIBLE",
                        remediation=_REMEDIATION["kit"], brand=brand))
                    break
    if len(indicator_paths) >= 3 or len(indicator_kinds) >= 3:
        findings.append(_finding(
            Severity.HIGH, "phishing-kit-cluster",
            f"Phishing-kit indicator cluster ({len(indicator_paths)} "
            "entries)",
            f"{len(indicator_paths)} provided listing entries match "
            f"{len(indicator_kinds)} distinct kit indicator families "
            f"({', '.join(sorted(indicator_kinds))}); together this is "
            "consistent with a deployed credential-harvest kit in the "
            "provided web root.",
            evidence="; ".join(sorted(indicator_paths)[:8]),
            remediation=_REMEDIATION["kit"],
            indicator_count=len(indicator_paths),
            indicator_kinds=sorted(indicator_kinds)))
    return findings[:MAX_FINDINGS]


# --- page HTML ------------------------------------------------------------

_EXFIL_HOSTS = ("api.telegram.org", "discord.com/api/webhooks",
                "discordapp.com/api/webhooks", "webhook.site",
                "requestbin", "pipedream.net", "formsubmit.co",
                "getform.io", "formspree.io", "api.telegram",
                "hooks.slack.com", "pastebin.com/api")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict[str, Any]] = []
        self.assets: List[str] = []
        self.scripts: List[str] = []
        self.all_inputs: List[Dict[str, Any]] = []
        self.refresh_urls: List[str] = []
        self._form: Optional[Dict[str, Any]] = None
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Any]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._form = {"action": a.get("action", ""),
                          "method": (a.get("method") or "get").lower(),
                          "inputs": []}
            self.forms.append(self._form)
        elif tag == "input":
            entry = {
                "type": (a.get("type") or "text").lower(),
                "name": a.get("name", ""),
                "autocomplete": a.get("autocomplete", ""),
                "in_form": self._form is not None}
            self.all_inputs.append(entry)
            if self._form is not None:
                self._form["inputs"].append(entry)
        elif tag in ("img", "link", "script", "iframe"):
            src = a.get("src") or a.get("href") or ""
            if src:
                self.assets.append(src)
            if tag == "script":
                self._in_script = True
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.assets.append(a.get("content", ""))
            refresh = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)",
                                a.get("content", ""), re.I)
            if refresh:
                self.refresh_urls.append(refresh.group(1))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script and data.strip():
            self.scripts.append(data[:20000])


def _host_of(url: str) -> str:
    url = str(url or "").strip()
    if url.startswith("//"):
        url = "https:" + url
    if "://" not in url:
        return ""
    return normalize_domain(urllib.parse.urlsplit(url).hostname or "")


def _is_owned_host(host: str, owned: Sequence[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in owned if d)


def analyze_page_html(html: str, *, name: str = "",
                      page_host: str = "",
                      owned_domains: Sequence[str] = ()
                      ) -> List[Finding]:
    """Credential-harvest indicators in one provided page (detection only)."""
    text = str(html or "")[:MAX_PAGE_CHARS]
    owned = [normalize_domain(d) for d in owned_domains
             if normalize_domain(d)]
    page_host_n = normalize_domain(page_host)
    parser = _PageParser()
    try:
        parser.feed(text)
    except Exception:                      # malformed HTML: regex fallback
        parser.forms = []
    findings: List[Finding] = []
    label = name or page_host_n or "provided page"

    def add(sev, kind, title, desc, evidence="", **meta):
        findings.append(_finding(
            sev, kind, title, desc, evidence=evidence, file_path=name,
            remediation=_REMEDIATION["kit"], page=label, **meta))

    password_forms = []
    for form in parser.forms:
        inputs = form["inputs"]
        has_password = any(i["type"] == "password" for i in inputs)
        sensitive = [i for i in inputs
                     if re.search(r"(?i)otp|one[-_]?time|pin|cc[-_]?number|"
                                  r"card|cvv|cvc|ssn|seed|mnemonic",
                                  i["name"] + " " + i["autocomplete"])]
        if not (has_password or sensitive):
            continue
        password_forms.append(form)
        action = form["action"]
        action_host = _host_of(action)
        exfil = next((h for h in _EXFIL_HOSTS
                      if h in action.lower()), "")
        external = bool(action_host) and not _is_owned_host(action_host, owned) \
            and action_host != page_host_n
        if exfil:
            add(Severity.CRITICAL, "credential-exfil-endpoint",
                f"Credential form posts to exfil endpoint ({label})",
                "Provided page has a password/sensitive-field form whose "
                f"action targets a known message/webhook exfil service "
                f"({exfil.split('/')[0]}). Endpoint token redacted.",
                evidence=f"action-host={action_host} service="
                         f"{exfil.split('/')[0]}",
                action_host=action_host, service=exfil.split("/")[0])
        elif external:
            add(Severity.HIGH, "credential-form-external-post",
                f"Credential form posts to external host ({label})",
                f"Password/sensitive form action host {action_host} is "
                "neither the page host nor an owned domain in the "
                "provided data.",
                evidence=f"action-host={action_host} page-host="
                         f"{page_host_n or '(unknown)'}",
                action_host=action_host)
        elif action_host and not owned and not page_host_n:
            add(Severity.MEDIUM, "credential-form-external-post",
                f"Credential form posts to absolute external URL ({label})",
                "No page/owned host was provided to compare against; "
                f"the credential form posts to {action_host}. Confirm "
                "this is your identity provider.",
                evidence=f"action-host={action_host}",
                action_host=action_host)
        if re.match(r"(?i)\s*(javascript|data|vbscript)\s*:", action):
            add(Severity.HIGH, "credential-form-javascript-action",
                f"Credential form action is a script URL ({label})",
                "A password/sensitive form whose action is a "
                "javascript:/data: URL hands credentials to inline "
                "script instead of a verifiable endpoint -- a harvest "
                "construction, never a legitimate login post.",
                evidence=f"action-scheme="
                         f"{action.strip().split(':', 1)[0].lower()}:")
        if form["method"] == "get" and has_password:
            add(Severity.MEDIUM, "credential-form-get",
                f"Password form uses GET ({label})",
                "Credentials submitted by GET land in URLs, logs and "
                "browser history.",
                evidence=f"method=get action-host={action_host or '(relative)'}")
        if sensitive and (external or exfil):
            add(Severity.HIGH, "sensitive-field-harvest-form",
                f"OTP/card/secret fields post externally ({label})",
                "Provided form collects one-time-code/card/secret-style "
                "fields and posts them off-site.",
                evidence="fields=" + ",".join(
                    sorted({re.sub(r'[^a-z-]', '', (i['autocomplete'] or
                              'sensitive').lower()) for i in sensitive})),
                sensitive_field_count=len(sensitive))

    has_password_input = any(i["type"] == "password"
                             for i in parser.all_inputs)
    # exfil endpoints anywhere in markup/scripts (token never reproduced)
    for url in _URL_RE.findall(text)[:200]:
        low = url.lower()
        hit = next((h for h in _EXFIL_HOSTS if h in low), "")
        if hit and (password_forms or has_password_input) and not any(
                f.metadata.get("kind") == "credential-exfil-endpoint"
                for f in findings):
            host = _host_of(url)
            add(Severity.CRITICAL, "credential-exfil-endpoint",
                f"Exfil endpoint referenced on credential page ({label})",
                f"Provided page references {hit.split('/')[0]} alongside "
                "a password form; any embedded bot/webhook token is "
                "redacted from this report.",
                evidence=f"endpoint-host={host} service={hit.split('/')[0]}",
                action_host=host, service=hit.split("/")[0])
            break

    # brand-asset hotlinking + password form
    if password_forms:
        for asset in parser.assets[:200]:
            host = _host_of(asset)
            if not host or host == page_host_n:
                continue
            brand_hit = _is_owned_host(host, owned) or \
                any(b in asset.lower() for b in _BRANDS)
            posts_elsewhere = any(
                _host_of(f["action"]) not in ("", host)
                for f in password_forms)
            if brand_hit and posts_elsewhere:
                add(Severity.HIGH, "brand-asset-hotlink-password-form",
                    f"Brand assets hotlinked on credential page ({label})",
                    f"Page hotlinks assets from {host} (owned/brand "
                    "source) while its password form posts elsewhere -- "
                    "a classic impersonation-page construction.",
                    evidence=f"asset-host={host}", asset_host=host)
                break

    # obfuscated exfil JS as observation
    script_text = "\n".join(parser.scripts)[:200000]
    if script_text:
        obfuscation = bool(re.search(
            r"eval\s*\(\s*(atob|unescape|String\.fromCharCode)|"
            r"document\.write\s*\(\s*unescape|"
            r"(?:\\x[0-9a-fA-F]{2}){12,}|"
            r"String\.fromCharCode\s*\((?:\s*\d+\s*,){8,}",
            script_text))
        reads_secret = bool(re.search(
            r"(?i)password|document\.cookie", script_text))
        sends = bool(re.search(
            r"fetch\s*\(|XMLHttpRequest|sendBeacon|\$\.ajax|axios\.",
            script_text))
        external_send = any(
            _host_of(u) and not _is_owned_host(_host_of(u), owned)
            and _host_of(u) != page_host_n
            for u in _URL_RE.findall(script_text)[:50])
        if sends and reads_secret and (obfuscation or external_send):
            add(Severity.HIGH, "obfuscated-exfil-js",
                f"Script reads credentials/cookies and sends them ({label})",
                "Provided page script references password/cookie data "
                "and a network send"
                + (" with obfuscation (eval/atob/char-code patterns)"
                   if obfuscation else " to an external host")
                + ". Observation from provided HTML only.",
                evidence=f"obfuscation={obfuscation} "
                         f"external-send={external_send}")
        elif obfuscation and password_forms:
            add(Severity.MEDIUM, "obfuscated-exfil-js",
                f"Obfuscated script on credential page ({label})",
                "Provided credential page contains eval/atob-style "
                "obfuscated script; review what it does before trusting "
                "the page.",
                evidence="obfuscation=True")

    # password input with no form: script-driven harvest shape.  A
    # same-origin SPA login fetch is legitimate, so this requires the
    # script send to target an external/exfil host.
    orphan_password = any(i["type"] == "password" and not i["in_form"]
                          for i in parser.all_inputs)
    if orphan_password and script_text:
        sends = bool(re.search(
            r"fetch\s*\(|XMLHttpRequest|sendBeacon|\$\.ajax|axios\.",
            script_text))
        script_urls = _URL_RE.findall(script_text)[:50]
        external_urls = [u for u in script_urls
                         if _host_of(u)
                         and not _is_owned_host(_host_of(u), owned)
                         and _host_of(u) != page_host_n]
        exfil_script = any(h in u.lower() for u in script_urls
                           for h in _EXFIL_HOSTS)
        if sends and (external_urls or exfil_script):
            host = _host_of(external_urls[0]) if external_urls else ""
            add(Severity.HIGH, "credential-input-exfil-script",
                f"Password input outside a form posts via script "
                f"({label})",
                "Provided page collects a password outside any form "
                "and its script sends data to an external host -- the "
                "formless harvest shape that form-action checks miss.",
                evidence=f"script-host={host or '(exfil service)'}",
                action_host=host)

    # meta-refresh bounce off a credential page to a foreign host
    if has_password_input:
        for refresh_url in parser.refresh_urls[:10]:
            refresh_host = _host_of(refresh_url)
            if not refresh_host or refresh_host == page_host_n or \
                    _is_owned_host(refresh_host, owned):
                continue
            lookalike_refresh = any(
                score_lookalike(own, refresh_host)["score"] >= 40
                for own in owned)
            add(Severity.HIGH if lookalike_refresh else Severity.MEDIUM,
                "credential-page-meta-refresh-external",
                f"Credential page meta-refreshes to foreign host "
                f"({label})",
                f"Provided credential page bounces visitors to "
                f"{refresh_host}"
                + (" (a lookalike of the owned domain)"
                   if lookalike_refresh else "")
                + " via meta refresh.",
                evidence=f"refresh-host={refresh_host}",
                action_host=refresh_host)
            break
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Email authentication depth (provided DNS records only)
# --------------------------------------------------------------------------

def _parse_records(data: Any) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Normalise record shapes -> (records, extras)."""
    extras: Dict[str, Any] = {}
    records: List[Dict[str, str]] = []
    if isinstance(data, dict):
        for key in ("domain", "zone", "inventory_complete", "complete",
                    "spf_checked", "dmarc_checked", "dkim_checked",
                    "mta_sts_policy", "checked"):
            if key in data:
                extras[key] = data[key]
        raw = data.get("records") or data.get("dns_records") or []
        # explicit shorthand fields
        domain = str(data.get("domain") or data.get("zone") or "")
        if data.get("spf") or data.get("spf_record"):
            raw = list(raw) + [{"name": domain, "type": "TXT",
                                "value": str(data.get("spf") or
                                             data.get("spf_record"))}]
        if data.get("dmarc") or data.get("dmarc_record"):
            raw = list(raw) + [{"name": f"_dmarc.{domain}", "type": "TXT",
                                "value": str(data.get("dmarc") or
                                             data.get("dmarc_record"))}]
        for entry in data.get("dkim") or data.get("dkim_selectors") or []:
            if isinstance(entry, dict):
                sel = str(entry.get("selector") or "default")
                records.append({
                    "name": f"{sel}._domainkey.{domain}", "type": "TXT",
                    "value": str(entry.get("value") or ""),
                    "key_bits": str(entry.get("key_bits") or
                                    entry.get("key_size") or
                                    entry.get("bits") or "")})
        if isinstance(raw, dict):      # {name: {type: value}} / {name: value}
            flat = []
            for name, val in raw.items():
                if isinstance(val, dict):
                    for rtype, rval in val.items():
                        for v in (rval if isinstance(rval, list) else [rval]):
                            flat.append({"name": name, "type": rtype,
                                         "value": v})
                else:
                    flat.append({"name": name, "type": "TXT", "value": val})
            raw = flat
    elif isinstance(data, (list, tuple)):
        raw = list(data)
    else:
        raw = []
    for entry in list(raw or [])[:MAX_RECORDS]:
        if isinstance(entry, dict):
            name = str(entry.get("name") or entry.get("host") or "")
            rtype = str(entry.get("type") or entry.get("record_type")
                        or "TXT").upper()
            value = entry.get("value")
            if value is None:
                value = entry.get("data") or entry.get("txt") or ""
            if isinstance(value, (list, tuple)):
                value = "".join(str(v) for v in value)
            records.append({"name": normalize_domain(name) or name.lower(),
                            "type": rtype,
                            "value": str(value).strip().strip('"')[:2000],
                            "key_bits": str(entry.get("key_bits") or "")})
        elif isinstance(entry, str):
            parsed = _parse_zone_line(entry)
            if parsed:
                records.append(parsed)
    return records, extras


_ZONE_LINE_RE = re.compile(
    r"^(\S+)\s+(?:\d+\s+)?(?:IN\s+)?(TXT|MX|CNAME|A|AAAA|NS|CAA)\s+(.+)$",
    re.I)


def _parse_zone_line(line: str) -> Optional[Dict[str, str]]:
    m = _ZONE_LINE_RE.match(str(line or "").strip())
    if not m:
        return None
    name, rtype, value = m.groups()
    return {"name": normalize_domain(name), "type": rtype.upper(),
            "value": value.strip().strip('"')[:2000], "key_bits": ""}


def _record_domain(name: str, explicit: str) -> str:
    name = normalize_domain(name)
    for prefix in ("_dmarc.", "_bimi.", "_mta-sts.", "_smtp._tls."):
        if name.startswith(prefix):
            return name[len(prefix):]
    if "._domainkey." in name:
        return name.split("._domainkey.", 1)[1]
    if name.startswith("default._bimi."):
        return name[len("default._bimi."):]
    if "._bimi." in name:
        return name.split("._bimi.", 1)[1]
    return explicit or name


def _tags(value: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in str(value or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


_SPF_MECHANISMS = {"all", "include", "a", "mx", "ptr", "exists", "ip4",
                   "ip6"}
_SPF_LOOKUP_MECHS = {"include", "a", "mx", "ptr", "exists"}


def _spf_tokens(value: str) -> List[Tuple[str, str, str]]:
    """[(qualifier, mechanism, argument)] skipping v=spf1/modifiers."""
    tokens = []
    for raw in str(value or "").split():
        low = raw.lower()
        if low == "v=spf1":
            continue
        if "=" in raw and not re.match(r"^[+\-~?]?(include|a|mx|ptr|"
                                       r"exists|ip4|ip6|all)[:/]", low):
            name, _, arg = raw.partition("=")
            tokens.append(("", name.lower(), arg))
            continue
        qualifier = ""
        body = raw
        if body[:1] in "+-~?":
            qualifier, body = body[0], body[1:]
        mech = re.split(r"[:/]", body, 1)[0].lower()
        arg = body[len(mech):].lstrip(":")
        tokens.append((qualifier, mech, arg))
    return tokens


def analyze_email_auth(data: Any, *, domain: str = ""
                       ) -> Tuple[List[Finding], Dict[str, Dict[str, Any]]]:
    """SPF/DKIM/DMARC/BIMI/MTA-STS/TLS-RPT from provided records.

    Absence findings fire only when the provided data shows an inventory
    (``inventory_complete``, a ``*_checked`` flag, or MX presence), so a
    partial record dump does not invent missing-record claims.
    """
    records, extras = _parse_records(data)
    explicit = normalize_domain(domain or extras.get("domain") or
                                extras.get("zone") or "")
    findings: List[Finding] = []
    posture: Dict[str, Dict[str, Any]] = {}
    if not records and not explicit:
        return findings, posture

    by_domain: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for record in records:
        by_domain[_record_domain(record["name"], explicit)].append(record)
    if explicit and explicit not in by_domain:
        by_domain[explicit] = []
    # SPF include targets are record sources, not posture domains of
    # their own unless explicitly the domain under review.
    spf_by_name: Dict[str, str] = {}
    for record in records:
        if record["type"] == "TXT" and \
                record["value"].lower().startswith("v=spf1"):
            spf_by_name.setdefault(record["name"], record["value"])

    complete = bool(extras.get("inventory_complete") or
                    extras.get("complete") or extras.get("checked"))

    def add(sev, kind, title, desc, dom, evidence="", **meta):
        findings.append(_finding(
            sev, kind, title, desc, evidence=evidence or f"domain={dom}",
            confidence="LIKELY" if sev in (Severity.HIGH, Severity.CRITICAL)
            else "POSSIBLE",
            remediation=_REMEDIATION["mail"], domain=dom, **meta))

    for dom in sorted(by_domain):
        if explicit and dom != explicit:
            continue
        recs = by_domain[dom]
        txt = [r for r in recs if r["type"] == "TXT"]
        has_mx = any(r["type"] == "MX" for r in recs)
        inventory = complete or has_mx

        def txt_at(prefix: str, value_prefix: str) -> List[str]:
            return [r["value"] for r in txt
                    if r["name"] == prefix + dom
                    and r["value"].lower().startswith(value_prefix)]

        spf_values = [r["value"] for r in txt
                      if r["name"] in (dom, "") and
                      r["value"].lower().startswith("v=spf1")]
        dmarc_values = txt_at("_dmarc.", "v=dmarc1")
        dkim_recs = [r for r in txt if "._domainkey." in r["name"]]
        bimi_values = [r["value"] for r in txt
                       if "._bimi." in r["name"] and
                       r["value"].lower().startswith("v=bimi1")]
        mta_values = txt_at("_mta-sts.", "v=stsv1")
        tlsrpt_values = txt_at("_smtp._tls.", "v=tlsrptv1")

        # A no-mail domain (null MX "0 ." plus SPF -all) neither sends
        # nor receives mail: DMARC enforcement, DKIM, MTA-STS, TLS-RPT
        # and BIMI absence/enforcement findings do not apply to it.
        # (SPF +all still fires -- it authorises spoofed sending.)
        mx_values = [r["value"].strip() for r in recs if r["type"] == "MX"]
        null_mx = bool(mx_values) and all(
            v.split()[-1:] == ["."] for v in mx_values)
        spf_hard_fail = any(
            re.search(r"(?<!\S)-all(?!\S)", v.lower())
            for v in spf_values)
        no_mail = null_mx and spf_hard_fail

        p: Dict[str, Any] = {
            "spf_present": bool(spf_values), "spf_lookups": 0,
            "no_mail_domain": no_mail,
            "dmarc_present": bool(dmarc_values), "dmarc_policy": "",
            "dkim_present": bool(dkim_recs),
            "dkim_selectors": sorted(
                r["name"].split("._domainkey.")[0] for r in dkim_recs)[:20],
            "bimi_present": bool(bimi_values),
            "mta_sts_present": bool(mta_values),
            "tls_rpt_present": bool(tlsrpt_values),
            "mx_present": has_mx, "records_examined": len(recs),
        }
        posture[dom] = p

        # ---- SPF
        if inventory and not spf_values and \
                (has_mx or extras.get("spf_checked") or complete):
            add(Severity.MEDIUM, "spf-missing", f"No SPF record for {dom}",
                "Provided inventory shows no SPF policy; sender spoofing "
                "faces no SPF signal.", dom)
        if len(spf_values) > 1:
            add(Severity.MEDIUM, "spf-multiple-records",
                f"Multiple SPF records for {dom}",
                "More than one SPF TXT record is a permanent error; "
                "receivers may ignore SPF entirely.", dom,
                count=len(spf_values))
        if spf_values:
            lookups, cycle, chain_plus_all = _spf_lookup_count(
                spf_values[0], dom, spf_by_name)
            p["spf_lookups"] = lookups
            tokens = _spf_tokens(spf_values[0])
            mechs = [m for _, m, _ in tokens]
            evidence = redact_text(spf_values[0], 200)
            all_tok = [(q, m) for q, m, _ in tokens if m == "all"]
            redirect = [a for _, m, a in tokens if m == "redirect"]
            if any(q in ("+", "") for q, _ in all_tok):
                add(Severity.HIGH, "spf-plus-all",
                    f"SPF +all allows any sender for {dom}",
                    "The SPF policy authorises the whole internet to "
                    "send as this domain.", dom, evidence)
            elif any(q == "?" for q, _ in all_tok):
                add(Severity.MEDIUM, "spf-neutral-all",
                    f"SPF ?all is neutral for {dom}",
                    "Neutral SPF gives receivers no spoofing signal.",
                    dom, evidence)
            elif any(q == "~" for q, _ in all_tok):
                add(Severity.LOW, "spf-softfail-all",
                    f"SPF ~all (softfail) for {dom}",
                    "Softfail is weaker than -all once senders are known.",
                    dom, evidence)
            if not all_tok and not redirect:
                add(Severity.MEDIUM, "spf-missing-all",
                    f"SPF has no all/redirect terminator for {dom}",
                    "Without an all mechanism or redirect, non-matching "
                    "senders get a neutral result.", dom, evidence)
            if redirect and all_tok:
                add(Severity.LOW, "spf-redirect-with-all",
                    f"SPF redirect combined with all for {dom}",
                    "redirect is ignored when an all mechanism is present.",
                    dom, evidence)
            for _, mech, arg in tokens:
                if mech in ("ip4", "ip6") and (
                        arg.endswith("/0") or arg in ("0.0.0.0", "::")):
                    add(Severity.HIGH, "spf-overbroad-network",
                        f"SPF {mech} authorises an entire address space "
                        f"for {dom}",
                        f"The {mech}:{arg} mechanism authorises far more "
                        "senders than any real mail infrastructure.", dom,
                        evidence)
                elif mech == "ptr":
                    add(Severity.LOW, "spf-ptr-mechanism",
                        f"SPF ptr mechanism for {dom}",
                        "ptr is slow, unreliable and deprecated by "
                        "RFC 7208.", dom, evidence)
                elif mech not in _SPF_MECHANISMS and \
                        mech not in ("redirect", "exp"):
                    add(Severity.LOW, "spf-unknown-mechanism",
                        f"Unknown SPF mechanism '{mech}' for {dom}",
                        "Unrecognised mechanisms cause permerror at "
                        "receivers.", dom, evidence, mechanism=mech)
            if lookups > 10:
                add(Severity.MEDIUM, "spf-too-many-lookups",
                    f"SPF exceeds 10 DNS lookups for {dom} ({lookups})",
                    "Counting include chains present in the provided "
                    "records, evaluation exceeds the RFC 7208 limit and "
                    "permerrors, losing SPF protection.", dom,
                    f"domain={dom} lookups={lookups}", lookups=lookups)
            elif lookups >= 8:
                add(Severity.LOW, "spf-lookup-headroom",
                    f"SPF near lookup limit for {dom} ({lookups}/10)",
                    "Little headroom remains before SPF permerrors; "
                    "unprovided include targets could push it over.",
                    dom, f"domain={dom} lookups={lookups}",
                    lookups=lookups)
            if cycle:
                add(Severity.MEDIUM, "spf-include-cycle",
                    f"SPF include cycle involving {dom}",
                    "Provided include chain loops back on itself; "
                    "receivers permerror.", dom)
            if chain_plus_all:
                add(Severity.HIGH, "spf-include-plus-all",
                    f"SPF include chain reaches +all for {dom}",
                    "An included policy in the provided records ends in "
                    "+all, authorising any sender.", dom)

        # ---- DMARC
        if inventory and not dmarc_values and not no_mail and \
                (has_mx or extras.get("dmarc_checked") or complete):
            add(Severity.MEDIUM, "dmarc-missing",
                f"No DMARC record for {dom}",
                "No DMARC policy means spoofed mail faces no "
                "domain-level enforcement or reporting.", dom)
        if len(dmarc_values) > 1:
            add(Severity.MEDIUM, "dmarc-multiple-records",
                f"Multiple DMARC records for {dom}",
                "Receivers ignore DMARC when multiple records exist.",
                dom, count=len(dmarc_values))
        dmarc_policy = ""
        if dmarc_values:
            tags = _tags(dmarc_values[0])
            dmarc_policy = (tags.get("p") or "").lower()
            p["dmarc_policy"] = dmarc_policy
            p["dmarc_pct"] = tags.get("pct", "100")
            p["dmarc_alignment"] = {
                "adkim": tags.get("adkim", "r"), "aspf": tags.get("aspf", "r")}
            evidence = redact_text(dmarc_values[0], 200)
            if dmarc_policy not in ("none", "quarantine", "reject"):
                add(Severity.MEDIUM, "dmarc-invalid-policy",
                    f"DMARC policy missing/invalid for {dom}",
                    "The p= tag is absent or not none/quarantine/reject; "
                    "receivers ignore the record.", dom, evidence)
            elif dmarc_policy == "none" and not no_mail:
                add(Severity.MEDIUM, "dmarc-p-none",
                    f"DMARC p=none (monitor only) for {dom}",
                    "DMARC is published but not enforcing; spoofed mail "
                    "is still delivered.", dom, evidence)
            pct_raw = tags.get("pct", "100")
            try:
                pct = int(pct_raw)
            except ValueError:
                pct = -1
                add(Severity.LOW, "dmarc-invalid-pct",
                    f"DMARC pct is not a number for {dom}",
                    "Invalid pct values are ignored or permerror.",
                    dom, evidence)
            if pct > 100:
                add(Severity.LOW, "dmarc-invalid-pct",
                    f"DMARC pct out of range for {dom}",
                    "pct above 100 is invalid; receivers ignore it or "
                    "permerror.", dom, evidence)
            if 0 <= pct < 100:
                add(Severity.LOW, "dmarc-pct-partial",
                    f"DMARC pct={pct} partial enforcement for {dom}",
                    "Only a fraction of failing mail gets the DMARC "
                    "policy.", dom, evidence, pct=pct)
            sp = (tags.get("sp") or "").lower()
            strength = {"none": 0, "quarantine": 1, "reject": 2}
            if sp in strength and dmarc_policy in strength and \
                    strength[sp] < strength[dmarc_policy]:
                add(Severity.LOW, "dmarc-weak-subdomain-policy",
                    f"DMARC sp={sp} weakens subdomains of {dom}",
                    "Subdomain policy is weaker than the organisational "
                    "policy, inviting subdomain spoofing.", dom, evidence)
            if not tags.get("rua"):
                add(Severity.LOW, "dmarc-missing-rua",
                    f"DMARC has no rua reporting for {dom}",
                    "Without aggregate reports you cannot see who is "
                    "sending as (or spoofing) this domain.", dom, evidence)
            else:
                rua_domains = [normalize_domain(m.split("@")[-1])
                               for m in re.findall(r"mailto:([^,;!\s]+)",
                                                   tags["rua"], re.I)]
                external_rua = [d for d in rua_domains
                                if d and d != dom and
                                not d.endswith("." + dom)]
                if external_rua:
                    add(Severity.LOW, "dmarc-external-rua",
                        f"DMARC reports go to external domain for {dom}",
                        "Aggregate reports are directed outside the "
                        "domain; confirm the external authorisation "
                        "record exists (not verifiable offline) and that "
                        "the recipient is intended.", dom,
                        f"domain={dom} rua-domain={external_rua[0]}")
            if tags.get("adkim", "r") == "r" and \
                    tags.get("aspf", "r") == "r" and \
                    dmarc_policy in ("none", "quarantine"):
                add(Severity.LOW, "dmarc-relaxed-alignment",
                    f"DMARC relaxed alignment for {dom}",
                    "Both DKIM and SPF alignment are relaxed (adkim=r, "
                    "aspf=r) while enforcement is not reject; subdomain "
                    "alignment can satisfy DMARC for spoofed "
                    "organisational-domain mail.", dom, evidence)

        # ---- DKIM
        if (extras.get("dkim_checked") or inventory) \
                and not dkim_recs and not no_mail:
            add(Severity.MEDIUM, "dkim-missing",
                f"No DKIM selector found for {dom}",
                "Checked selectors publish no DKIM key; mail cannot be "
                "DKIM-aligned.", dom)
        for record in dkim_recs[:50]:
            selector = record["name"].split("._domainkey.")[0]
            value = record["value"]
            tags = _tags(value)
            if value and not value.lower().startswith("v=dkim1"):
                add(Severity.LOW, "dkim-missing-version",
                    f"DKIM record without v=DKIM1 for selector {selector}",
                    "Some verifiers reject selector records without the "
                    "version tag.", dom, f"selector={selector}",
                    selector=selector)
            pub = tags.get("p", None)
            if pub is not None and pub == "":
                add(Severity.HIGH, "dkim-revoked-key",
                    f"DKIM key revoked/empty for selector {selector}",
                    "An empty p= tag revokes the selector; mail signed "
                    "with it fails verification.", dom,
                    f"selector={selector}", selector=selector)
                continue
            bits: Optional[int] = None
            if record.get("key_bits"):
                try:
                    bits = int(float(record["key_bits"]))
                except ValueError:
                    bits = None
            key_type = (tags.get("k") or "rsa").lower()
            if bits is None and pub and key_type == "rsa":
                bits = _rsa_bits_estimate(pub)
            if key_type == "rsa" and bits and 0 < bits < 2048:
                add(Severity.HIGH if bits < 1024 else Severity.MEDIUM,
                    "dkim-weak-key",
                    f"Weak DKIM key (~{bits}-bit) for selector {selector}",
                    "Short RSA DKIM keys can be factored, enabling "
                    "forged signatures. Size estimated from the provided "
                    "public key length.", dom,
                    f"selector={selector} key_bits~{bits}",
                    selector=selector, key_bits=bits)
            if "y" in (tags.get("t") or "").split(":"):
                add(Severity.LOW, "dkim-testing-mode",
                    f"DKIM selector {selector} in testing mode (t=y)",
                    "Testing mode tells verifiers to ignore failures.",
                    dom, f"selector={selector}", selector=selector)
            hashes = (tags.get("h") or "").lower()
            if hashes and "sha256" not in hashes and "sha1" in hashes:
                add(Severity.MEDIUM, "dkim-weak-hash",
                    f"DKIM selector {selector} allows only sha1",
                    "h=sha1 restricts signatures to a deprecated hash.",
                    dom, f"selector={selector}", selector=selector)

        # ---- BIMI / MTA-STS / TLS-RPT presence + detail
        if inventory and not bimi_values and dmarc_values and not no_mail:
            add(Severity.INFO, "bimi-missing",
                f"No BIMI record for {dom}",
                "No brand-indicator record in the provided inventory; "
                "mail clients cannot show a verified logo, weakening a "
                "visual anti-impersonation cue.", dom)
        for value in bimi_values[:1]:
            tags = _tags(value)
            logo = tags.get("l", "")
            if not logo:
                add(Severity.MEDIUM, "bimi-missing-logo",
                    f"BIMI record without logo (l=) for {dom}",
                    "A BIMI record with no logo URL does nothing.", dom)
            elif not logo.lower().startswith("https://"):
                add(Severity.LOW, "bimi-insecure-logo",
                    f"BIMI logo not served over HTTPS for {dom}",
                    "BIMI logos must be HTTPS SVG; plain HTTP will be "
                    "rejected by clients.", dom,
                    f"logo-host={_host_of(logo)}")
            if dmarc_policy and dmarc_policy not in ("quarantine", "reject"):
                add(Severity.LOW, "bimi-dmarc-not-enforcing",
                    f"BIMI ineffective while DMARC is not enforcing "
                    f"for {dom}",
                    "BIMI requires DMARC quarantine/reject at pct=100.",
                    dom)
        if inventory and not mta_values and has_mx and not no_mail:
            add(Severity.LOW, "mta-sts-missing",
                f"No MTA-STS record for {dom}",
                "Senders get no policy requiring TLS to your MX, "
                "leaving inbound mail open to downgrade/MITM.", dom)
        for value in mta_values[:1]:
            if not _tags(value).get("id"):
                add(Severity.LOW, "mta-sts-missing-id",
                    f"MTA-STS record without id for {dom}",
                    "The id tag versions the policy; without it senders "
                    "may not refresh.", dom)
        policy = extras.get("mta_sts_policy")
        if policy:
            parsed_policy = _parse_mta_sts_policy(policy)
            p["mta_sts_mode"] = parsed_policy.get("mode", "")
            mode = parsed_policy.get("mode", "")
            if mode in ("none", "testing"):
                add(Severity.LOW, "mta-sts-not-enforcing",
                    f"MTA-STS mode={mode} for {dom}",
                    "Provided MTA-STS policy is not enforcing TLS.", dom)
            max_age = parsed_policy.get("max_age")
            if isinstance(max_age, int) and 0 < max_age < 86400:
                add(Severity.LOW, "mta-sts-short-max-age",
                    f"MTA-STS max_age is short ({max_age}s) for {dom}",
                    "Short policy lifetimes weaken downgrade protection "
                    "between fetches.", dom, max_age=max_age)
            mx_patterns = [str(p).lower().rstrip(".")
                           for p in parsed_policy.get("mx") or []]
            mx_hosts = [v.split()[-1].lower().rstrip(".")
                        for v in mx_values if v.split()
                        and v.split()[-1] != "."]
            if mx_patterns and mx_hosts and not any(
                    host == pattern or
                    (pattern.startswith("*.") and
                     host.endswith(pattern[1:]))
                    for host in mx_hosts for pattern in mx_patterns):
                add(Severity.MEDIUM, "mta-sts-mx-mismatch",
                    f"MTA-STS policy MX patterns match no MX host "
                    f"for {dom}",
                    "Provided MTA-STS policy authorises MX patterns "
                    "that match none of the provided MX hosts; "
                    "enforcing senders will refuse delivery or ignore "
                    "the policy.",
                    dom, f"domain={dom} mx-patterns="
                         f"{','.join(mx_patterns[:3])}")
        # ---- CAA (only malformed records: absence is not claimed
        # from a partial inventory)
        for record in [r for r in recs if r["type"] == "CAA"][:20]:
            caa_match = re.match(
                r'^\s*(\d+)\s+(issuewild|issue|iodef)\s+(.+)$',
                record["value"], re.I)
            caa_value = caa_match.group(3).strip() if caa_match else ""
            if not caa_match or not (
                    caa_value.startswith('"') or caa_value == ";"):
                add(Severity.LOW, "caa-malformed",
                    f"Malformed CAA record for {dom}",
                    "Provided CAA record does not parse as "
                    "'flags tag \"value\"'; CAs may ignore it, losing "
                    "issuance restriction.",
                    dom, f"domain={dom} caa-tag="
                         f"{caa_match.group(2).lower() if caa_match else 'unknown'}")
        if inventory and not tlsrpt_values and has_mx and not no_mail:
            add(Severity.LOW, "tls-rpt-missing",
                f"No TLS-RPT record for {dom}",
                "No SMTP TLS reporting address in the provided "
                "inventory; delivery/TLS failures stay invisible.", dom)
        for value in tlsrpt_values[:1]:
            if not _tags(value).get("rua"):
                add(Severity.LOW, "tls-rpt-missing-rua",
                    f"TLS-RPT record without rua for {dom}",
                    "A TLS-RPT record with no reporting address "
                    "collects nothing.", dom)
    return findings[:MAX_FINDINGS], posture


def _rsa_bits_estimate(pub_b64: str) -> Optional[int]:
    compact = re.sub(r"\s+", "", pub_b64)
    try:
        der = base64.b64decode(compact + "=" * (-len(compact) % 4),
                               validate=False)
    except Exception:
        return None
    if len(der) < 16:
        return max(256, (len(der) - 8) * 8)
    # SubjectPublicKeyInfo overhead is roughly 24-40 bytes for RSA.
    return max(0, (len(der) - 38) * 8)


def _spf_lookup_count(value: str, domain: str,
                      spf_by_name: Dict[str, str]
                      ) -> Tuple[int, bool, bool]:
    """(lookups incl. provided include chains, cycle, chain +all)."""
    total = 0
    cycle = False
    chain_plus_all = False

    def walk(record: str, seen: frozenset, depth: int) -> None:
        nonlocal total, cycle, chain_plus_all
        if depth > 10 or total > 50:
            return
        for qualifier, mech, arg in _spf_tokens(record):
            if mech in _SPF_LOOKUP_MECHS or mech == "redirect":
                total += 1
            if mech == "all" and qualifier in ("+", "") and depth > 0:
                chain_plus_all = True
            target = ""
            if mech == "include":
                target = normalize_domain(arg)
            elif mech == "redirect":
                target = normalize_domain(arg)
            if target:
                if target in seen:
                    cycle = True
                    continue
                nested = spf_by_name.get(target)
                if nested:
                    walk(nested, seen | {target}, depth + 1)

    walk(value, frozenset({domain}), 0)
    return total, cycle, chain_plus_all


def _parse_mta_sts_policy(policy: Any) -> Dict[str, Any]:
    if isinstance(policy, dict):
        out = {str(k).lower(): v for k, v in policy.items()}
        if isinstance(out.get("mx"), str):
            out["mx"] = [out["mx"]]
    else:
        out = {}
        mx_patterns: List[str] = []
        for line in str(policy or "").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "mx":
                    mx_patterns.append(v.strip().lower().rstrip("."))
                else:
                    out[k.strip().lower()] = v.strip()
        if mx_patterns:
            out["mx"] = mx_patterns
    if "max_age" in out:
        try:
            out["max_age"] = int(out["max_age"])
        except (TypeError, ValueError):
            out.pop("max_age", None)
    if "mode" in out:
        out["mode"] = str(out["mode"]).lower()
    return out


# --------------------------------------------------------------------------
# Exposed employee / org data (aggregate, masked)
# --------------------------------------------------------------------------

_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")
_ROLE_WORDS = {
    "executive": ("chief executive", "ceo", "chief financial", "cfo",
                  "chief information", "cio", "chief technology", "cto",
                  "chief operating", "coo", "president", "founder",
                  "managing director"),
    "finance": ("finance", "accounting", "payroll", "treasurer",
                "controller", "accounts payable"),
    "it_admin": ("it administrator", "system administrator",
                 "sysadmin", "network administrator", "it manager",
                 "help desk", "helpdesk", "service desk", "it support",
                 "security engineer", "information security"),
    "hr": ("human resources", "hr manager", "recruiter", "people team"),
    "management": ("director", "manager", "vice president", "vp of",
                   "head of", "team lead"),
    "engineering": ("engineer", "developer", "architect", "devops"),
}
_ALL_ROLE_PHRASES = sorted(
    ((phrase, cat) for cat, phrases in _ROLE_WORDS.items()
     for phrase in phrases), key=lambda x: -len(x[0]))
_NAME_ROLE_RE = re.compile(
    r"\b([A-Z][a-z]{1,30}(?:\s+[A-Z][a-z]{1,30}){1,2})\s*"
    r"(?:—|–|-|,|\||:|\()\s*([A-Za-z][A-Za-z &/]{2,60})")
_INTERNAL_HOST_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]{0,40}(?:\.[a-z0-9-]{1,63}){0,8}\."
    r"(?:local|corp|internal|intranet|lan|home|private))\b", re.I)
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
_CODENAME_RE = re.compile(
    r"(?i)\b(?:project|codename|code\s*name|internal\s+project)\s*[:\-]?\s*"
    r"[\"']?([A-Z][A-Za-z0-9]{2,30})[\"']?")
_META_RE = re.compile(
    r"(?im)(?:^|[.;]\s*|\n\s*)(author|creator|last[-\s]modified[-\s]by|"
    r"modified[-\s]by|company|manager|owner)\s*[:=]\s*([^.;\n]{1,80})")
_ROLE_LOCALS = {"support", "sales", "info", "admin", "help", "contact",
                "hello", "team", "hr", "it", "security", "abuse",
                "postmaster", "noreply", "no-reply", "billing", "press"}
_FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
              "proton.me", "protonmail.com", "icloud.com"}


def _email_pattern(local: str) -> str:
    parts = re.split(r"([._\-+])", local.lower())
    shape = []
    for part in parts:
        if part in "._-+":
            shape.append(part)
        elif part.isdigit():
            shape.append("digits")
        elif len(part) == 1:
            shape.append("initial")
        elif part:
            shape.append("word")
    return "".join(shape) or "word"


def analyze_exposure(texts: Any, *, metadata: Any = None
                     ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Aggregate exposure from provided text/documents/metadata.

    Names, codenames and internal hostnames are counted/categorised,
    never reproduced; email local parts are masked.
    """
    docs: List[str] = []
    if isinstance(texts, str):
        docs = [texts]
    elif isinstance(texts, dict):
        docs = [str(v) for v in list(texts.values())[:MAX_PAGES]]
    elif isinstance(texts, (list, tuple)):
        for item in list(texts)[:MAX_PAGES]:
            if isinstance(item, dict):
                docs.append(str(item.get("text") or item.get("content")
                                or item.get("body") or ""))
                meta = item.get("metadata") or item.get("meta")
                if isinstance(meta, dict):
                    docs.append("\n".join(f"{k}: {v}" for k, v in
                                          list(meta.items())[:50]))
            else:
                docs.append(str(item or ""))
    if isinstance(metadata, dict):
        docs.append("\n".join(f"{k}: {v}" for k, v in
                              list(metadata.items())[:100]))
    elif isinstance(metadata, (list, tuple)):
        for item in list(metadata)[:100]:
            if isinstance(item, dict):
                docs.append("\n".join(f"{k}: {v}" for k, v in
                                      list(item.items())[:50]))
    text = "\n".join(docs)[:MAX_TEXT_CHARS]

    findings: List[Finding] = []

    # emails + pattern inference exposure
    emails = _EMAIL_RE.findall(text)
    distinct = {(local.lower(), dom.lower()) for local, dom in emails}
    by_domain: Dict[str, List[str]] = defaultdict(list)
    for local, dom in distinct:
        by_domain[dom].append(local)
    role_count = sum(1 for local, _ in distinct
                     if local.lower() in _ROLE_LOCALS)
    free_mail = sum(1 for _, dom in distinct if dom in _FREE_MAIL)
    dominant_pattern, dominant_domain, dominant_share = "", "", 0.0
    for dom, locals_ in by_domain.items():
        people = [l for l in locals_ if l.lower() not in _ROLE_LOCALS]
        if len(people) < 3:
            continue
        patterns = Counter(_email_pattern(l) for l in people)
        pattern, count = patterns.most_common(1)[0]
        share = count / len(people)
        if share > dominant_share:
            dominant_pattern, dominant_domain, dominant_share = \
                pattern, dom, share
    email_summary = {
        "distinct": len(distinct), "role_addresses": role_count,
        "free_mail": free_mail,
        "domains": {d: len(v) for d, v in sorted(by_domain.items())[:20]},
        "pattern": dominant_pattern if dominant_share >= 0.6 else "",
        "pattern_domain": dominant_domain if dominant_share >= 0.6 else "",
        "pattern_share": round(dominant_share, 2),
    }
    if dominant_pattern and dominant_share >= 0.6:
        masked = [f"{l[:1]}***@{dominant_domain}"
                  for l in sorted(by_domain[dominant_domain])[:3]]
        findings.append(_finding(
            Severity.MEDIUM, "email-pattern-exposure",
            f"Predictable email pattern exposed for {dominant_domain}",
            f"{len(by_domain[dominant_domain])} provided addresses at "
            f"{dominant_domain} follow a '{dominant_pattern}' pattern "
            f"({int(dominant_share * 100)}% consistency), letting a "
            "social engineer guess addresses for named employees.",
            evidence="masked samples: " + ", ".join(masked),
            remediation=_REMEDIATION["exposure"],
            domain=dominant_domain, pattern=dominant_pattern,
            address_count=len(by_domain[dominant_domain])))
    elif len(distinct) >= 10:
        findings.append(_finding(
            Severity.LOW, "email-address-exposure",
            f"{len(distinct)} email addresses in provided artifacts",
            "Bulk address exposure feeds phishing target lists even "
            "without a single dominant pattern.",
            evidence=f"distinct={len(distinct)} domains="
                     f"{len(by_domain)}",
            remediation=_REMEDIATION["exposure"],
            distinct=len(distinct)))

    # employee names + roles (count/category only)
    people: set = set()
    role_categories: Counter = Counter()
    for match in _NAME_ROLE_RE.finditer(text[:MAX_TEXT_CHARS]):
        name, tail = match.group(1), match.group(2).lower()
        category = next((cat for phrase, cat in _ALL_ROLE_PHRASES
                         if phrase in tail), "")
        if category:
            people.add(name.lower())
            role_categories[category] += 1
    reports_to = len(re.findall(r"(?i)\breports\s+to\b", text))
    employee_summary = {"count": len(people),
                        "role_categories": dict(role_categories),
                        "reports_to_mentions": reports_to}
    sensitive_roles = sum(role_categories.get(c, 0) for c in
                          ("executive", "finance", "it_admin", "hr"))
    if len(people) >= 3 or sensitive_roles >= 2:
        findings.append(_finding(
            Severity.MEDIUM if sensitive_roles else Severity.LOW,
            "employee-role-exposure",
            f"Employee names/roles exposed ({len(people)} people)",
            "Provided artifacts name employees alongside roles"
            + (f", including {sensitive_roles} executive/finance/IT/HR "
               "roles that are prime social-engineering targets"
               if sensitive_roles else "")
            + ". Names are aggregated here, not reproduced.",
            evidence=f"people={len(people)} categories="
                     f"{dict(role_categories)}",
            remediation=_REMEDIATION["exposure"],
            people=len(people), role_categories=dict(role_categories),
            reports_to_mentions=reports_to))

    # internal hostnames / private addressing
    hosts = {h.lower() for h in _INTERNAL_HOST_RE.findall(text)}
    suffixes = Counter(h.rsplit(".", 1)[-1] for h in hosts)
    private_ips = set(_PRIVATE_IP_RE.findall(text))
    host_summary = {"internal_hostnames": len(hosts),
                    "suffixes": dict(suffixes),
                    "private_ips": len(private_ips)}
    if len(hosts) >= 2 or (hosts and private_ips):
        findings.append(_finding(
            Severity.MEDIUM, "internal-hostname-exposure",
            f"Internal hostnames exposed ({len(hosts)} distinct)",
            "Provided artifacts reveal internal naming "
            f"({', '.join('.' + s for s in sorted(suffixes))})"
            + (f" and {len(private_ips)} private IP address(es)"
               if private_ips else "")
            + ", useful for pretexting and internal phishing lures. "
            "Hostnames aggregated, not reproduced.",
            evidence=f"hostnames={len(hosts)} suffixes={dict(suffixes)} "
                     f"private_ips={len(private_ips)}",
            remediation=_REMEDIATION["exposure"], **host_summary))

    # project codenames
    codenames = {m.lower() for m in _CODENAME_RE.findall(text)
                 if m.lower() not in ("management", "manager", "the",
                                      "plan", "name")}
    if len(codenames) >= 2 or (codenames and hosts):
        findings.append(_finding(
            Severity.LOW, "project-codename-exposure",
            f"Internal project codename(s) exposed ({len(codenames)})",
            "Provided artifacts mention internal project codenames; "
            "knowing them makes pretexts far more convincing. "
            "Codenames counted, not reproduced.",
            evidence=f"codenames={len(codenames)}",
            remediation=_REMEDIATION["exposure"],
            codename_count=len(codenames)))

    # document metadata author/company fields
    meta_fields: Counter = Counter()
    meta_values: set = set()
    for field_name, value in _META_RE.findall(text):
        meta_fields[field_name.lower().replace(" ", "-")] += 1
        meta_values.add(value.strip().lower()[:80])
    if meta_fields and (sum(meta_fields.values()) >= 2 or
                        len(meta_values) >= 2):
        findings.append(_finding(
            Severity.LOW, "document-metadata-exposure",
            "Document metadata identifies authors/organisation",
            f"Provided artifacts carry {sum(meta_fields.values())} "
            "author/company metadata field(s) "
            f"({', '.join(sorted(meta_fields))}); values aggregated, "
            "not reproduced.",
            evidence=f"fields={dict(meta_fields)} "
                     f"distinct_values={len(meta_values)}",
            remediation=_REMEDIATION["exposure"],
            fields=dict(meta_fields), distinct_values=len(meta_values)))

    summary = {"emails": email_summary, "employees": employee_summary,
               "hosts": host_summary, "codenames": len(codenames),
               "metadata_fields": dict(meta_fields),
               "documents": len(docs), "chars_examined": len(text)}
    return findings[:MAX_FINDINGS], summary


# --------------------------------------------------------------------------
# Offline discovery: seed-corpus asset discovery + permutation watchlist
# --------------------------------------------------------------------------
# D4 discovery for this lane is corpus-seeded and offline by design: the
# operator supplies a seed corpus they already hold (CT-log dump, zone
# export, sitemap/robots, crawl or log text, saved pages) and the lane
# discovers the asset graph inside it -- owned subdomains, lookalikes
# nobody listed as candidates, mail-capable lookalikes, takeover-prone
# CNAMEs, third-party dependencies -- instead of only scoring a
# candidate list it was handed.  The permutation watchlist is the
# monitoring counterpart: generated lookalike permutations are only
# intersected with the corpus (or reported as a watchlist); nothing is
# resolved, registered, fetched or contacted.

OSINT_INTEL_VERSION = "2026-12-31.1"
MAX_CORPUS_TEXTS = 500
MAX_DISCOVERED_HOSTS = 20000
MAX_WATCHLIST = 10000

# Subdomain-takeover-prone service suffixes (offline fingerprint intel):
# a CNAME into one of these is only a risk if the target resource was
# released, which provided data cannot prove -- hence MEDIUM/POSSIBLE.
_TAKEOVER_SUFFIXES = (
    "github.io", "gitlab.io", "bitbucket.io", "herokuapp.com",
    "herokudns.com", "s3.amazonaws.com", "s3-website", "azurewebsites.net",
    "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
    "ghost.io", "surge.sh", "netlify.app", "vercel.app", "firebaseapp.com",
    "web.app", "readthedocs.io", "gitbook.io", "zendesk.com",
    "freshdesk.com", "helpscoutdocs.com", "uservoice.com",
    "statuspage.io", "tumblr.com", "wordpress.com", "pantheonsite.io",
    "acquia-sites.com", "fastly.net", "shopify.com", "myshopify.com",
    "unbouncepages.com", "cargocollective.com", "smugmug.com",
    "strikingly.com", "tilda.ws", "webflow.io", "framer.website",
    "bubbleapps.io", "softr.app", "glide.page",
)
_SENSITIVE_LABELS = frozenset((
    "admin", "staging", "stage", "dev", "development", "internal",
    "intranet", "jenkins", "gitlab", "vpn", "vault", "grafana",
    "kibana", "debug", "preprod", "uat", "phpmyadmin", "db", "corp",
    "backup", "backups", "test", "testing", "qa", "sandbox", "beta",
    "old", "legacy", "private", "secure-admin", "console", "panel",
    "cpanel", "webmin", "prometheus", "elastic", "solr", "redis",
    "mongo", "mysql", "postgres", "jira", "confluence", "bitbucket",
    "ci", "build", "deploy", "ops", "monitor", "status-internal",
))
_WATCHLIST_TLDS = ("com", "net", "org", "io", "co", "info", "online",
                   "site", "app", "login", "support", "secure", "example",
                   "invalid")
_WATCHLIST_KEYWORDS = ("login", "secure", "verify", "account", "support",
                       "auth", "sso", "portal", "mail", "update")
_HOMOGLYPH_SUBS = {"o": "0", "l": "1", "i": "1", "e": "3", "s": "5",
                   "a": "@", "m": "rn", "w": "vv", "d": "cl"}


def generate_lookalike_watchlist(owned_domains: Sequence[str], *,
                                 limit: int = 2000
                                 ) -> List[Dict[str, str]]:
    """Defensive permutation watchlist for owned domains (offline).

    dnstwist-class techniques -- omission, transposition, doubling,
    keyboard-adjacent substitution, hyphen/keyword combosquat, TLD swap,
    homoglyph substitution, TLD-in-label -- generated locally for
    monitoring/intersection with a supplied corpus.  Nothing here is
    resolved or registered.  Deterministic and bounded.
    """
    limit = max(0, min(int(limit or 0), MAX_WATCHLIST))
    out: List[Dict[str, str]] = []
    seen: set = set()
    owned_norm = [normalize_domain(d) for d in
                  _str_list(list(owned_domains or []), MAX_OWNED)]
    owned_norm = [d for d in owned_norm if d]

    def emit(domain: str, owned: str, technique: str) -> bool:
        domain = normalize_domain(domain)
        if not domain or domain in seen or len(out) >= limit:
            return len(out) < limit
        if any(domain == o or domain.endswith("." + o)
               for o in owned_norm):
            return True
        seen.add(domain)
        out.append({"domain": domain, "owned": owned,
                    "technique": technique})
        return len(out) < limit

    for owned in owned_norm:
        brand, tld, _ = _registrable(decode_punycode(owned))
        if not brand or not tld:
            continue
        suffix = "." + tld
        # omission / transposition / doubling
        for i in range(len(brand)):
            if not emit(brand[:i] + brand[i + 1:] + suffix,
                        owned, "omission"):
                return out
        for i in range(len(brand) - 1):
            swapped = brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:]
            if not emit(swapped + suffix, owned, "transposition"):
                return out
        for i in range(len(brand)):
            if not emit(brand[:i + 1] + brand[i] + brand[i + 1:] + suffix,
                        owned, "doubling"):
                return out
        # keyboard-adjacent substitution
        for i, ch in enumerate(brand):
            for row in _KEYBOARD_ROWS:
                if ch not in row:
                    continue
                idx = row.index(ch)
                for neighbour in (idx - 1, idx + 1):
                    if 0 <= neighbour < len(row):
                        variant = brand[:i] + row[neighbour] + brand[i + 1:]
                        if not emit(variant + suffix, owned,
                                    "keyboard-adjacent"):
                            return out
        # hyphen / keyword combosquat
        for keyword in _WATCHLIST_KEYWORDS:
            for variant in (f"{brand}-{keyword}", f"{keyword}-{brand}",
                            f"{brand}{keyword}", f"{keyword}{brand}"):
                if not emit(variant + suffix, owned, "hyphen-keyword"):
                    return out
        # TLD swap + TLD-in-label
        for other_tld in _WATCHLIST_TLDS:
            if other_tld != tld:
                if not emit(f"{brand}.{other_tld}", owned, "tld-swap"):
                    return out
        if not emit(f"{brand}{tld}.com", owned, "tld-in-label"):
            return out
        if not emit(f"{brand}-{tld}.com", owned, "tld-in-label"):
            return out
        # homoglyph substitution (ASCII skeleton variants)
        for i, ch in enumerate(brand):
            sub = _HOMOGLYPH_SUBS.get(ch)
            if sub:
                if not emit(brand[:i] + sub + brand[i + 1:] + suffix,
                            owned, "homoglyph"):
                    return out
    return out


_BARE_DOMAIN_RE = re.compile(
    r"(?<![\w.-])(\*\.)?((?:xn--[a-z0-9-]{2,59}|[a-z0-9](?:[a-z0-9-]{0,61}"
    r"[a-z0-9])?)(?:\.(?:xn--[a-z0-9-]{2,59}|[a-z0-9](?:[a-z0-9-]{0,61}"
    r"[a-z0-9])?))*\.(?:com|net|org|io|co|info|biz|me|app|dev|site|"
    r"online|cloud|security|support|login|example|invalid|local|corp|"
    r"internal|lan|home|private|uk|de|fr|nl|au|ca|in|jp|br|xyz|top|"
    r"click|link|live|tech|ai|gg|tv|cc|us|eu|asia|pro|name|mobi))\b",
    re.I)


def _corpus_parts(corpus: Any, _depth: int = 0) -> Dict[str, Any]:
    """Normalise a seed corpus into texts/pages/dns/ct/listing parts."""
    parts: Dict[str, Any] = {"texts": [], "pages": [], "dns": [],
                             "ct_entries": [], "listing": []}
    if _depth > 4 or corpus is None:
        return parts
    if isinstance(corpus, str):
        parts["texts"].append(corpus)
        return parts
    if isinstance(corpus, (list, tuple)):
        for item in list(corpus)[:MAX_CORPUS_TEXTS]:
            sub = _corpus_parts(item, _depth + 1)
            for key in parts:
                parts[key].extend(sub[key])
        return parts
    if not isinstance(corpus, dict):
        return parts
    for key in ("corpus", "seed_corpus", "discovery_corpus",
                "baseline_corpus"):
        if corpus.get(key) is not None:
            sub = _corpus_parts(corpus[key], _depth + 1)
            for part_key in parts:
                parts[part_key].extend(sub[part_key])
    for key in ("texts", "documents", "docs", "text", "sitemap",
                "robots", "robots_txt"):
        value = corpus.get(key)
        if isinstance(value, str):
            parts["texts"].append(value)
        elif isinstance(value, (list, tuple)):
            parts["texts"].extend(str(v) for v in list(value)[:200])
    pages = corpus.get("pages") or corpus.get("html_pages") or []
    if corpus.get("html"):
        pages = list(pages) + [corpus["html"]]
    for page in list(pages)[:MAX_PAGES]:
        if isinstance(page, dict):
            parts["pages"].append(str(page.get("html") or
                                      page.get("content") or
                                      page.get("body") or ""))
            host = normalize_domain(page.get("host") or
                                    page.get("url") or "")
            if host:
                parts["texts"].append(host)
        else:
            parts["pages"].append(str(page or ""))
    for key in ("dns", "dns_records", "records"):
        if corpus.get(key) is not None:
            parts["dns"].append(corpus[key])
    for key in ("ct_entries", "ct", "certificates", "cert_transparency"):
        value = corpus.get(key)
        if isinstance(value, list):
            parts["ct_entries"].extend(
                e for e in value[:5000] if isinstance(e, dict))
        elif isinstance(value, dict):
            parts["ct_entries"].append(value)
    for key in ("files", "file_listing", "listing", "web_root",
                "artifacts"):
        if corpus.get(key):
            parts["listing"].extend(_listing_paths(corpus[key]))
    return parts


def _hosts_in_text(text: str) -> List[str]:
    hosts: List[str] = []
    seen: set = set()
    for match in _BARE_DOMAIN_RE.finditer(text or ""):
        host = normalize_domain(match.group(2))
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
        if len(hosts) >= MAX_DISCOVERED_HOSTS:
            break
    return hosts


def discover_assets(corpus: Any, *,
                    owned_domains: Sequence[str] = (),
                    supplied_candidates: Sequence[str] = ()
                    ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Discover the exposed-asset graph inside a supplied seed corpus.

    Offline and bounded: hosts are extracted from corpus text/pages/CT
    entries/DNS records, classified against the owned domains and the
    generated permutation watchlist, and dependency edges (CNAME/MX/SPF
    include/DMARC rua/BIMI logo/form+asset hosts) are recorded.  A
    lookalike found here was *discovered*, not handed in as a candidate.
    """
    parts = _corpus_parts(corpus)
    owned = [normalize_domain(d) for d in
             _str_list(list(owned_domains or []), MAX_OWNED)]
    owned = [d for d in owned if d]
    supplied = {normalize_domain(c) for c in
                _str_list(list(supplied_candidates or []), MAX_CANDIDATES)}
    watchlist = generate_lookalike_watchlist(owned, limit=MAX_WATCHLIST)
    watch_by_domain = {w["domain"]: w for w in watchlist}

    hosts: Dict[str, set] = defaultdict(set)   # host -> sources
    dependencies: List[Dict[str, str]] = []
    dep_seen: set = set()

    def note(host: str, source: str) -> str:
        host = normalize_domain(host)
        if host and len(hosts) < MAX_DISCOVERED_HOSTS:
            hosts[host].add(source)
        return host

    def edge(src: str, dst: str, kind: str) -> None:
        src, dst = normalize_domain(src), normalize_domain(dst)
        if not src or not dst or (src, dst, kind) in dep_seen:
            return
        dep_seen.add((src, dst, kind))
        if len(dependencies) < 5000:
            dependencies.append({"from": src, "to": dst, "kind": kind})
        note(dst, kind)

    texts = (parts["texts"] + parts["pages"])[:MAX_CORPUS_TEXTS]
    joined = "\n".join(str(t)[:MAX_TEXT_CHARS] for t in texts)
    joined = joined[:MAX_TEXT_CHARS]
    for host in _hosts_in_text(joined):
        note(host, "corpus-text")
    for local, dom in _EMAIL_RE.findall(joined):
        note(dom, "email")

    wildcard_sans: set = set()
    for entry in parts["ct_entries"]:
        raw_vals = [str(entry.get("common_name") or "")]
        name_value = entry.get("name_value")
        if isinstance(name_value, list):
            raw_vals.extend(str(x) for x in name_value)
        elif name_value:
            raw_vals.extend(str(name_value).splitlines())
        for raw in raw_vals:
            clean = raw.strip().lower().rstrip(".")
            if clean.startswith("*."):
                wildcard_sans.add(clean)
                note(clean[2:], "ct-wildcard")
            elif clean:
                note(clean, "ct")

    # DNS records inside the corpus: names, targets, mail capability.
    dns_records: List[Dict[str, str]] = []
    dns_complete = False
    for dns_data in parts["dns"]:
        records, extras = _parse_records(dns_data)
        dns_records.extend(records[:MAX_RECORDS])
        dns_complete = dns_complete or bool(
            extras.get("inventory_complete") or extras.get("complete"))
    record_names = {r["name"] for r in dns_records}
    address_names = {r["name"] for r in dns_records
                     if r["type"] in ("A", "AAAA", "CNAME")}
    mail_capable: set = set()
    cnames: List[Tuple[str, str]] = []
    mx_targets: List[Tuple[str, str]] = []
    wildcard_records: List[str] = []
    for record in dns_records:
        name, rtype, value = record["name"], record["type"], record["value"]
        if name.startswith("*."):
            wildcard_records.append(name)
            note(name[2:], "dns-wildcard")
        elif name:
            note(name, "dns")
        if rtype == "CNAME":
            target = note(value, "cname")
            cnames.append((name, target))
            edge(name, target, "cname")
        elif rtype == "MX":
            target = value.split()[-1] if value.split() else ""
            if target and target != ".":
                target = note(target, "mx")
                mx_targets.append((name, target))
                edge(name, target, "mx")
                mail_capable.add(name)
        elif rtype == "NS":
            edge(name, value, "ns")
        elif rtype == "TXT":
            low = value.lower()
            if low.startswith("v=spf1"):
                mail_capable.add(name)
                for _q, mech, arg in _spf_tokens(value):
                    if mech in ("include", "redirect") and arg:
                        edge(name, arg, "spf-" + mech)
            elif low.startswith("v=dmarc1"):
                mail_capable.add(name.replace("_dmarc.", "", 1)
                                 if name.startswith("_dmarc.") else name)
                for mailto in re.findall(r"mailto:([^,;!\s]+)", value, re.I):
                    edge(name, mailto.split("@")[-1], "dmarc-rua")
            elif low.startswith("v=bimi1"):
                logo = _tags(value).get("l", "")
                if logo:
                    edge(name, _host_of(logo), "bimi-logo")
            elif "._domainkey." in name:
                mail_capable.add(name.split("._domainkey.", 1)[1])

    # classification
    owned_subdomains: List[str] = []
    sensitive_subdomains: List[str] = []
    lookalikes: List[Dict[str, Any]] = []
    third_party: List[str] = []
    internal: List[str] = []
    for host in sorted(hosts):
        if any(host == o for o in owned):
            continue
        if _is_owned_host(host, owned):
            owned_subdomains.append(host)
            labels = set()
            for own in owned:
                if host.endswith("." + own):
                    labels.update(p for p in re.split(
                        r"[.-]", host[:-(len(own) + 1)]) if p)
            if labels & _SENSITIVE_LABELS:
                sensitive_subdomains.append(host)
            continue
        if host.rsplit(".", 1)[-1] in ("local", "corp", "internal",
                                       "intranet", "lan", "home",
                                       "private"):
            internal.append(host)
            continue
        best: Optional[Dict[str, Any]] = None
        for own in owned:
            hit = score_lookalike(own, host)
            if best is None or hit["score"] > best["score"]:
                best = hit
        if best and best["score"] >= 40:
            best = dict(best)
            watch = watch_by_domain.get(host)
            best["watchlist_technique"] = \
                watch["technique"] if watch else ""
            best["sources"] = sorted(hosts[host])
            lookalikes.append(best)
        else:
            third_party.append(host)
    # One lookalike asset per registrable domain: mx.corp-login.example
    # is the same impersonation asset as corp-login.example, not a
    # second discovery.  Keep the highest score, shortest host on ties.
    by_registrable: Dict[str, Dict[str, Any]] = {}
    for hit in lookalikes:
        sld, tld, _labels = _registrable(
            decode_punycode(hit["candidate"]))
        key = f"{sld}.{tld}" if tld else hit["candidate"]
        current = by_registrable.get(key)
        if current is None or (hit["score"], -len(hit["candidate"])) > \
                (current["score"], -len(current["candidate"])):
            by_registrable[key] = hit
    lookalikes = sorted(by_registrable.values(),
                        key=lambda h: (-h["score"], h["candidate"]))
    lookalike_hosts = {hit["candidate"] for hit in lookalikes}
    mail_capable_lookalikes = sorted(
        h for h in lookalike_hosts
        if h in mail_capable or any(
            m == h or m.endswith("." + h) for m in mail_capable))
    takeover_cnames = [(name, target) for name, target in cnames
                       if _is_owned_host(name, owned) and any(
                           target == s or target.endswith("." + s)
                           or s in target for s in _TAKEOVER_SUFFIXES)]

    findings: List[Finding] = []

    def add(sev, kind, title, desc, evidence="", **meta):
        findings.append(_finding(
            sev, kind, title, desc, evidence=evidence,
            confidence="LIKELY" if sev in (Severity.HIGH,
                                           Severity.CRITICAL)
            else "POSSIBLE",
            remediation=_REMEDIATION["domain"], **meta))

    supplied_registrable = set()
    for cand in supplied:
        sld, tld, _labels = _registrable(decode_punycode(cand))
        supplied_registrable.add(f"{sld}.{tld}" if tld else cand)
    for hit in lookalikes[:MAX_FINDINGS]:
        sld, tld, _labels = _registrable(
            decode_punycode(hit["candidate"]))
        if hit["candidate"] in supplied or \
                (f"{sld}.{tld}" if tld else hit["candidate"]) in \
                supplied_registrable:
            continue
        sev = (Severity.HIGH if hit["score"] >= 80 else
               Severity.MEDIUM if hit["score"] >= 60 else Severity.LOW)
        add(sev, "discovered-lookalike-domain",
            f"Lookalike domain discovered in seed corpus: "
            f"{hit['candidate']} (score {hit['score']})",
            f"Corpus discovery found {hit['candidate']} resembling owned "
            f"domain {hit['owned']}: {'; '.join(hit['reasons'])}"
            + (f"; matches generated watchlist permutation "
               f"({hit['watchlist_technique']})"
               if hit["watchlist_technique"] else "")
            + ". It was not supplied as a candidate; registration/"
              "resolution were not checked (offline).",
            evidence=f"candidate={hit['candidate']} owned={hit['owned']} "
                     f"sources={','.join(hit['sources'])}",
            candidate=hit["candidate"], owned=hit["owned"],
            score=hit["score"], reasons=hit["reasons"],
            watchlist_technique=hit["watchlist_technique"])
    for host in mail_capable_lookalikes:
        add(Severity.HIGH, "discovered-lookalike-mail-capable",
            f"Discovered lookalike is mail-capable: {host}",
            "Corpus DNS records give this lookalike MX/SPF/DMARC/DKIM "
            "presence, so it can send (and plausibly receive) mail "
            "impersonating the owned domain.",
            evidence=f"candidate={host}", candidate=host)
    for host in sensitive_subdomains[:200]:
        add(Severity.LOW, "discovered-sensitive-subdomain",
            f"Sensitive subdomain discovered in seed corpus: {host}",
            "Corpus discovery reveals internal/sensitive naming under "
            "the owned domain; assume attackers enumerate it too.",
            evidence=f"subdomain={host}", subdomain=host)
    for name in sorted(wildcard_sans):
        if _is_owned_host(name[2:], owned):
            add(Severity.LOW, "discovered-wildcard-san",
                f"Wildcard certificate name in corpus: {name}",
                "A wildcard SAN in the supplied CT/corpus data broadens "
                "blast radius if a private key is compromised.",
                evidence=f"san={name}", san=name)
    for name, target in takeover_cnames:
        add(Severity.MEDIUM, "discovered-takeover-prone-cname",
            f"Owned name CNAMEs to takeover-prone service: {name}",
            f"{name} points at {target}, a service where released "
            "resources can be re-claimed by third parties. Provided "
            "data cannot prove the target is dangling; verify the "
            "resource is still claimed by you.",
            evidence=f"name={name} cname={target}", name=name,
            cname=target)
    if dns_complete:
        for name, target in cnames:
            if _is_owned_host(target, owned) and \
                    target not in address_names:
                add(Severity.MEDIUM, "dns-dangling-cname",
                    f"Dangling CNAME in provided inventory: {name}",
                    f"{name} CNAMEs to {target}, which has no A/AAAA/"
                    "CNAME record in the complete provided inventory.",
                    evidence=f"name={name} cname={target}", name=name,
                    cname=target)
    for name in sorted(set(wildcard_records)):
        if _is_owned_host(name[2:], owned):
            add(Severity.LOW, "dns-wildcard-record",
                f"Wildcard DNS record in provided inventory: {name}",
                "A wildcard record answers for every subdomain, "
                "masking dangling names and easing impersonation "
                "subdomains.",
                evidence=f"name={name}", name=name)
    cname_names = {name for name, _ in cnames}
    for name, target in mx_targets:
        if target in cname_names:
            add(Severity.MEDIUM, "mx-points-to-cname",
                f"MX target is a CNAME: {name} -> {target}",
                "MX records must point at address records, not CNAMEs "
                "(RFC 2181); delivery and alignment checks break "
                "unpredictably.",
                evidence=f"name={name} mx={target}", name=name, mx=target)

    # URL-level corpus signals: brand on foreign host, cleartext, exfil.
    brands = [_registrable(decode_punycode(o))[0] for o in owned]
    brands = [b for b in brands if len(b) >= 3]
    seen_url_kinds: set = set()
    for url in _URL_RE.findall(joined)[:2000]:
        host = _host_of(url)
        if not host:
            continue
        low_url = url.lower()
        path = urllib.parse.urlsplit(url).path.lower()
        if url.lower().startswith("http://") and (
                _is_owned_host(host, owned) or host in lookalike_hosts) \
                and ("cleartext", host) not in seen_url_kinds:
            seen_url_kinds.add(("cleartext", host))
            add(Severity.LOW, "discovered-cleartext-brand-url",
                f"Cleartext brand URL in seed corpus: {host}",
                "Corpus references the owned/lookalike brand over "
                "plain HTTP, where credentials and content can be "
                "intercepted or rewritten.",
                evidence=f"host={host}", host=host)
        if brands and not _is_owned_host(host, owned) and \
                host not in lookalike_hosts:
            segments = [s for s in re.split(r"[^a-z0-9]+", path) if s]
            if any(b in segments for b in brands) and any(
                    k in path for k in ("login", "verify", "secure",
                                        "signin", "account", "password")) \
                    and ("brand-foreign", host) not in seen_url_kinds:
                seen_url_kinds.add(("brand-foreign", host))
                add(Severity.MEDIUM, "discovered-brand-on-foreign-host",
                    f"Brand credential path on foreign host: {host}",
                    "Corpus URL puts the owned brand label plus a "
                    "credential keyword in the path of a host that is "
                    "neither owned nor a scored lookalike -- a common "
                    "impersonation construction.",
                    evidence=f"host={host}", host=host)
        exfil = next((h for h in _EXFIL_HOSTS if h in low_url), "")
        if exfil and ("exfil", exfil) not in seen_url_kinds:
            seen_url_kinds.add(("exfil", exfil))
            add(Severity.MEDIUM, "discovered-exfil-endpoint-in-corpus",
                f"Exfil endpoint referenced in seed corpus "
                f"({exfil.split('/')[0]})",
                "Corpus references a known message/webhook exfil "
                "service; any embedded token is redacted. Confirm a "
                "legitimate integration owns this reference.",
                evidence=f"service={exfil.split('/')[0]} host={host}",
                host=host, service=exfil.split("/")[0])

    inventory: Dict[str, Any] = {
        "intel_version": OSINT_INTEL_VERSION,
        "hosts": sorted(hosts)[:MAX_DISCOVERED_HOSTS],
        "owned_subdomains": owned_subdomains,
        "sensitive_subdomains": sensitive_subdomains,
        "lookalikes": [hit["candidate"] for hit in lookalikes],
        "lookalike_detail": lookalikes[:200],
        "mail_capable_lookalikes": mail_capable_lookalikes,
        "third_party": third_party,
        "internal": internal,
        "takeover_cnames": [{"name": n, "cname": t}
                            for n, t in takeover_cnames],
        "dependencies": dependencies,
        "watchlist_size": len(watchlist),
        "watchlist_hits": sorted(h for h in lookalike_hosts
                                 if h in watch_by_domain),
        "wildcard_sans": sorted(wildcard_sans),
        "sources": {
            "texts": len(parts["texts"]), "pages": len(parts["pages"]),
            "ct_entries": len(parts["ct_entries"]),
            "dns_records": len(dns_records),
            "listing_entries": len(parts["listing"]),
        },
    }
    return findings[:MAX_FINDINGS], inventory


def _auth_snapshot(corpus: Any) -> Dict[str, Dict[str, Any]]:
    """Per-domain mail-auth posture of one snapshot (for differential)."""
    parts = _corpus_parts(corpus)
    snapshot: Dict[str, Dict[str, Any]] = {}
    for dns_data in parts["dns"]:
        _findings, posture = analyze_email_auth(dns_data)
        records, extras = _parse_records(dns_data)
        terminators: Dict[str, str] = {}
        for record in records:
            if record["type"] == "TXT" and \
                    record["value"].lower().startswith("v=spf1"):
                all_tok = [q for q, m, _a in _spf_tokens(record["value"])
                           if m == "all"]
                terminators[record["name"]] = all_tok[0] if all_tok else ""
        for dom, posture_entry in posture.items():
            entry = dict(posture_entry)
            entry["spf_terminator"] = terminators.get(dom, "")
            policy = extras.get("mta_sts_policy")
            if policy:
                entry["mta_sts_mode"] = _parse_mta_sts_policy(
                    policy).get("mode", "")
            snapshot[dom] = entry
    return snapshot


def analyze_osint_differential(baseline: Any, current: Any, *,
                               owned_domains: Sequence[str] = ()
                               ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Differential proof over two seed-corpus snapshots (offline).

    Discovers both snapshots and reports only what changed: new
    lookalikes/sensitive subdomains/takeover CNAMEs/third-party
    dependencies, a lookalike becoming mail-capable, and mail-auth
    regressions (DMARC/SPF weakening, DKIM selector removal, MTA-STS
    enforcement loss).  Identical snapshots produce no findings --
    the negative control that makes a diff finding evidence, not noise.
    """
    _base_findings, base_inv = discover_assets(
        baseline, owned_domains=owned_domains)
    _cur_findings, cur_inv = discover_assets(
        current, owned_domains=owned_domains)
    findings: List[Finding] = []

    def add(sev, kind, title, desc, evidence="", **meta):
        findings.append(_finding(
            sev, kind, title, desc, evidence=evidence,
            confidence="LIKELY" if sev in (Severity.HIGH,
                                           Severity.CRITICAL)
            else "POSSIBLE",
            remediation=_REMEDIATION["domain"], **meta))

    new_lookalikes = sorted(set(cur_inv["lookalikes"]) -
                            set(base_inv["lookalikes"]))
    for host in new_lookalikes:
        add(Severity.HIGH, "diff-new-lookalike-domain",
            f"New lookalike domain since baseline: {host}",
            "Present in the current corpus snapshot, absent from the "
            "baseline; differential evidence of a newly appearing "
            "impersonation asset.",
            evidence=f"candidate={host}", candidate=host)
    for host in sorted(set(cur_inv["sensitive_subdomains"]) -
                       set(base_inv["sensitive_subdomains"])):
        add(Severity.MEDIUM, "diff-new-sensitive-subdomain",
            f"New sensitive subdomain since baseline: {host}",
            "Sensitive owned naming appeared between snapshots; "
            "confirm it is authorised and hardened.",
            evidence=f"subdomain={host}", subdomain=host)
    base_takeover = {t["name"] for t in base_inv["takeover_cnames"]}
    for entry in cur_inv["takeover_cnames"]:
        if entry["name"] not in base_takeover:
            add(Severity.MEDIUM, "diff-new-takeover-prone-cname",
                f"New takeover-prone CNAME since baseline: "
                f"{entry['name']}",
                f"{entry['name']} now CNAMEs to {entry['cname']}, a "
                "re-claimable service suffix; verify the resource is "
                "claimed and monitored.",
                evidence=f"name={entry['name']} cname={entry['cname']}",
                name=entry["name"], cname=entry["cname"])
    for host in sorted(set(cur_inv["third_party"]) -
                       set(base_inv["third_party"]))[:200]:
        add(Severity.LOW, "diff-new-third-party-dependency",
            f"New third-party dependency since baseline: {host}",
            "A new external host appeared in the corpus; confirm the "
            "dependency is intended and assessed.",
            evidence=f"host={host}", host=host)
    for host in sorted(set(cur_inv["mail_capable_lookalikes"]) -
                       set(base_inv["mail_capable_lookalikes"])):
        if host in base_inv["lookalikes"]:
            add(Severity.HIGH, "diff-lookalike-became-mail-capable",
                f"Known lookalike became mail-capable: {host}",
                "The lookalike existed in the baseline without mail "
                "records and now publishes MX/SPF/DMARC/DKIM -- the "
                "step that turns a parked name into a spoofing "
                "platform.",
                evidence=f"candidate={host}", candidate=host)

    base_auth = _auth_snapshot(baseline)
    cur_auth = _auth_snapshot(current)
    dmarc_strength = {"": -1, "none": 0, "quarantine": 1, "reject": 2}
    spf_strength = {"+": 0, "": 0, "?": 1, "~": 2, "-": 3}
    for dom in sorted(set(base_auth) & set(cur_auth)):
        before, after = base_auth[dom], cur_auth[dom]
        if dmarc_strength.get(after.get("dmarc_policy", ""), -1) < \
                dmarc_strength.get(before.get("dmarc_policy", ""), -1) or \
                (before.get("dmarc_policy") and
                 after.get("dmarc_policy") == before.get("dmarc_policy")
                 and int(after.get("dmarc_pct", "100") or 100) <
                 int(before.get("dmarc_pct", "100") or 100)):
            add(Severity.HIGH, "diff-dmarc-regression",
                f"DMARC enforcement regressed for {dom}",
                f"DMARC moved from p={before.get('dmarc_policy') or 'none'}"
                f" pct={before.get('dmarc_pct', '100')} to "
                f"p={after.get('dmarc_policy') or 'none'} "
                f"pct={after.get('dmarc_pct', '100')} between snapshots.",
                evidence=f"domain={dom}", domain=dom)
        if before.get("spf_present") and (
                not after.get("spf_present") or
                spf_strength.get(after.get("spf_terminator", ""), 0) <
                spf_strength.get(before.get("spf_terminator", ""), 0)):
            add(Severity.HIGH, "diff-spf-regression",
                f"SPF enforcement regressed for {dom}",
                f"SPF terminator moved from "
                f"{before.get('spf_terminator') or '(none)'}all to "
                f"{after.get('spf_terminator') or '(none)'}all"
                + (" (record removed)" if not after.get("spf_present")
                   else "") + " between snapshots.",
                evidence=f"domain={dom}", domain=dom)
        removed_selectors = sorted(
            set(before.get("dkim_selectors") or []) -
            set(after.get("dkim_selectors") or []))
        if removed_selectors:
            add(Severity.MEDIUM, "diff-dkim-selector-removed",
                f"DKIM selector(s) removed for {dom}: "
                f"{', '.join(removed_selectors)}",
                "Selectors present in the baseline are gone from the "
                "current snapshot; mail signed with them now fails "
                "alignment.",
                evidence=f"domain={dom} selectors="
                         f"{','.join(removed_selectors)}",
                domain=dom, selectors=removed_selectors)
        if before.get("mta_sts_mode") == "enforce" and \
                after.get("mta_sts_mode") != "enforce":
            add(Severity.MEDIUM, "diff-mta-sts-regression",
                f"MTA-STS enforcement regressed for {dom}",
                f"MTA-STS mode moved from enforce to "
                f"{after.get('mta_sts_mode') or '(absent)'} between "
                "snapshots, reopening TLS downgrade.",
                evidence=f"domain={dom}", domain=dom)

    summary = {
        "new_lookalikes": new_lookalikes,
        "new_sensitive_subdomains": sorted(
            set(cur_inv["sensitive_subdomains"]) -
            set(base_inv["sensitive_subdomains"])),
        "new_third_party": sorted(set(cur_inv["third_party"]) -
                                  set(base_inv["third_party"])),
        "baseline_hosts": len(base_inv["hosts"]),
        "current_hosts": len(cur_inv["hosts"]),
        "intel_version": OSINT_INTEL_VERSION,
    }
    return findings[:MAX_FINDINGS], summary


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class OsintDefenseResult:
    findings: List[Finding] = field(default_factory=list)
    lookalikes: List[Dict[str, Any]] = field(default_factory=list)
    email_auth: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    exposure: Dict[str, Any] = field(default_factory=dict)
    discovery: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary, "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata} for f in self.findings],
            "lookalikes": self.lookalikes,
            "email_auth": self.email_auth,
            "exposure": self.exposure,
            "discovery": self.discovery,
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="osint_defense",
            description="Social-engineering/OSINT defense analysis of "
                        "provided artifacts (observed tier, offline, "
                        "defensive only)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "lookalikes": self.lookalikes,
                      "email_auth": self.email_auth,
                      "exposure": self.exposure,
                      "discovery": self.discovery,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def analyze_osint_defense(data: Any, *,
                          owned_domains: Sequence[str] = ()
                          ) -> OsintDefenseResult:
    """Analyse a provided bundle.

    Dict keys: ``owned_domains``, ``candidate_domains``/``candidates``,
    ``files``/``artifacts``/``file_listing``/``web_root`` (listing),
    ``pages`` (list of {name, host/url, html} or HTML strings) / ``html``,
    ``dns``/``dns_records``/``records``, ``texts``/``documents``/``docs``,
    ``metadata``, ``corpus``/``seed_corpus``/``ct_entries``/``sitemap``/
    ``robots_txt`` (offline seed-corpus discovery), and
    ``baseline_corpus``/``baseline`` (snapshot differential against the
    corpus).  A bare string is treated as page HTML if it contains
    markup, else as a document.
    """
    findings: List[Finding] = []
    sources: List[str] = []
    errors: List[str] = []
    lookalikes: List[Dict[str, Any]] = []
    email_auth: Dict[str, Dict[str, Any]] = {}
    exposure: Dict[str, Any] = {}
    discovery: Dict[str, Any] = {}
    candidates_examined = 0

    if isinstance(data, str):
        data = ({"pages": [data]} if "<" in data and ">" in data
                else {"texts": [data]})
    if not isinstance(data, dict):
        return OsintDefenseResult(
            errors=[f"unsupported osint-defense input: "
                    f"{type(data).__name__}"],
            summary={"findings": 0, "tier": TIER})

    owned = _str_list(list(owned_domains), MAX_OWNED) or _str_list(
        data.get("owned_domains") or data.get("owned") or
        data.get("domains"), MAX_OWNED)
    if owned_domains and data.get("owned_domains"):
        owned = _str_list(list(owned_domains) +
                          _str_list(data.get("owned_domains"), MAX_OWNED),
                          MAX_OWNED)
    owned = [normalize_domain(d) for d in owned if normalize_domain(d)]

    candidates = _str_list(data.get("candidate_domains") or
                           data.get("candidates") or
                           data.get("lookalike_candidates"),
                           MAX_CANDIDATES)
    if candidates:
        sources.append("candidate_domains")
        candidates_examined = min(len(candidates), MAX_CANDIDATES)
        if owned:
            found, lookalikes = analyze_lookalikes(owned, candidates)
            findings.extend(found)
        else:
            errors.append("candidate_domains provided without "
                          "owned_domains; lookalike scoring skipped")

    listing = (data.get("files") or data.get("artifacts") or
               data.get("file_listing") or data.get("web_root") or
               data.get("listing"))
    if listing:
        sources.append("file_listing")
        findings.extend(analyze_file_listing(listing,
                                             owned_domains=owned))

    pages = data.get("pages") or data.get("html_pages") or []
    if data.get("html"):
        pages = list(pages) + [data["html"]]
    if pages:
        sources.append("pages")
        for page in list(pages)[:MAX_PAGES]:
            if isinstance(page, dict):
                html = str(page.get("html") or page.get("content") or
                           page.get("body") or "")
                name = str(page.get("name") or page.get("path") or "")
                host = normalize_domain(page.get("host") or
                                        page.get("url") or "")
            else:
                html, name, host = str(page or ""), "", ""
            findings.extend(analyze_page_html(
                html, name=name, page_host=host, owned_domains=owned))

    dns = data.get("dns") or data.get("dns_records") or data.get("records")
    if dns:
        sources.append("dns")
        found, email_auth = analyze_email_auth(
            dns, domain=owned[0] if len(owned) == 1 else "")
        findings.extend(found)

    texts = (data.get("texts") or data.get("documents") or
             data.get("docs") or data.get("text"))
    if texts or data.get("metadata"):
        sources.append("texts")
        found, exposure = analyze_exposure(
            texts or [], metadata=data.get("metadata"))
        findings.extend(found)

    corpus = None
    for key in ("corpus", "seed_corpus", "discovery_corpus"):
        if data.get(key) is not None:
            corpus = data[key]
            break
    if corpus is None and any(data.get(key) is not None for key in
                              ("ct_entries", "sitemap", "robots_txt",
                               "robots")):
        corpus = {key: data[key] for key in
                  ("ct_entries", "sitemap", "robots_txt", "robots")
                  if data.get(key) is not None}
    if corpus is not None:
        sources.append("corpus_discovery")
        found, discovery = discover_assets(
            corpus, owned_domains=owned,
            supplied_candidates=candidates)
        findings.extend(found)
    baseline = None
    for key in ("baseline_corpus", "baseline", "previous_snapshot"):
        if data.get(key) is not None:
            baseline = data[key]
            break
    if baseline is not None:
        sources.append("snapshot_differential")
        current_snapshot = corpus if corpus is not None else {
            key: data[key] for key in
            ("texts", "documents", "pages", "dns", "dns_records",
             "records", "ct_entries", "files")
            if data.get(key) is not None}
        found, diff_summary = analyze_osint_differential(
            baseline, current_snapshot, owned_domains=owned)
        findings.extend(found)
        discovery = dict(discovery)
        discovery["differential"] = diff_summary

    # dedupe + bound + sort
    seen: set = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.title, f.file_path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "owned_domains": owned,
        "candidates_examined": candidates_examined,
        "lookalikes": len(lookalikes),
        "discovery": {
            "hosts": len(discovery.get("hosts") or []),
            "lookalikes": len(discovery.get("lookalikes") or []),
            "owned_subdomains": len(
                discovery.get("owned_subdomains") or []),
            "watchlist_size": discovery.get("watchlist_size", 0),
            "watchlist_hits": len(discovery.get("watchlist_hits") or []),
            "intel_version": discovery.get("intel_version", ""),
        } if discovery else {},
        "email_auth_domains": sorted(email_auth),
        "sources": list(sources),
        "tier": TIER,
    }
    return OsintDefenseResult(findings=unique, lookalikes=lookalikes,
                              email_auth=email_auth, exposure=exposure,
                              discovery=discovery,
                              summary=summary, errors=errors,
                              sources=sources)


def _merge_bundle(dst: Dict[str, Any], src: Dict[str, Any]) -> None:
    for key in ("owned_domains", "candidate_domains", "candidates",
                "files", "artifacts", "file_listing", "pages", "texts",
                "documents", "corpus", "seed_corpus", "ct_entries",
                "baseline_corpus"):
        if src.get(key):
            dst.setdefault(key, [])
            value = src[key]
            dst[key].extend(value if isinstance(value, list) else [value])
    for key in ("dns", "dns_records", "records", "metadata"):
        if src.get(key) and not dst.get(key):
            dst[key] = src[key]
        elif src.get(key) and key in ("records", "dns_records") and \
                isinstance(dst.get(key), list) and \
                isinstance(src[key], list):
            dst[key].extend(src[key])


def analyze_osint_defense_paths(paths: Sequence[str], *,
                                owned_domains: Sequence[str] = ()
                                ) -> OsintDefenseResult:
    """Analyse provided files/directories (bounded, offline).

    JSON bundles merge by key; ``.html`` files are pages; files whose
    name mentions candidates/domains are candidate lists; zone-style
    record files are DNS records; listing-named files are file listings;
    everything else is a document.  Directory entries themselves form a
    web-root listing.  Unreadable paths land in ``errors``.
    """
    errors: List[str] = []
    bundle: Dict[str, Any] = {}
    files: List[Tuple[str, str]] = []        # (full path, display name)
    listing: List[str] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, path)
                    files.append((full, rel))
                    listing.append(rel.replace(os.sep, "/"))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append((path, os.path.basename(path)))
        else:
            errors.append(f"{path}: not found")
    if listing:
        bundle["files"] = listing[:MAX_LISTING_ENTRIES]

    for full, name in files[:MAX_FILES]:
        try:
            if os.path.getsize(full) > MAX_FILE_BYTES:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(full, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        lower = name.lower()
        base = os.path.basename(lower)
        if lower.endswith(".json"):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                bundle.setdefault("texts", []).append(text)
                continue
            if isinstance(doc, dict):
                _merge_bundle(bundle, doc)
            elif isinstance(doc, list):
                bundle.setdefault("files", []).extend(
                    str(x.get("path") or x.get("name") or "")
                    if isinstance(x, dict) else str(x) for x in doc)
        elif lower.endswith((".html", ".htm")):
            bundle.setdefault("pages", []).append(
                {"name": name, "html": text})
        elif any(k in base for k in ("candidate", "lookalike")) or \
                base in ("domains.txt", "candidate-domains.txt"):
            bundle.setdefault("candidate_domains", []).extend(
                line.strip() for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#"))
        elif any(k in base for k in ("dns", "zone", "records")) or \
                "v=spf1" in text.lower() or "v=dmarc1" in text.lower():
            records = [r for r in (_parse_zone_line(line)
                                   for line in text.splitlines()) if r]
            if records:
                bundle.setdefault("records", []).extend(records)
            else:
                bundle.setdefault("texts", []).append(text)
        elif any(k in base for k in ("listing", "webroot", "web-root",
                                     "file-list")):
            bundle.setdefault("files", []).extend(
                line.strip() for line in text.splitlines() if line.strip())
        elif base.startswith(("sitemap", "robots")) or \
                "corpus" in base or base in ("ct-entries.txt",):
            # Seed-corpus files feed offline discovery, not exposure
            # aggregation: sitemap/robots/CT dumps are asset inventory.
            bundle.setdefault("corpus", []).append(text)
        else:
            bundle.setdefault("texts", []).append(text)

    result = analyze_osint_defense(bundle, owned_domains=owned_domains)
    result.errors = errors + result.errors
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class OsintDefenseScanner:
    """Scanner wrapper (same shape as the forensics/mobile lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "osint_defense"

    @property
    def description(self) -> str:
        return ("Social-engineering/OSINT defense analysis of provided "
                "artifacts (observed tier, offline, defensive only)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "osint_defense_paths", [])
                     or [])
        live_domains = [str(t) for t in
                        (getattr(self._settings, "live_osint_targets", [])
                         or []) if str(t or "").strip()]
        ct_endpoint = str(
            getattr(self._settings, "live_ct_endpoint", "") or "").strip()
        if not paths and not live_domains:
            result = ScanResult(scanner_name="osint_defense",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        owned = list(getattr(self._settings, "osint_owned_domains", [])
                     or [])
        findings: List[Finding] = []
        meta: Dict[str, Any] = {"enabled": True, "tier": TIER}
        if paths:
            analysis = analyze_osint_defense_paths(paths, owned_domains=owned)
            findings.extend(analysis.findings)
            meta.update({
                "summary": analysis.summary,
                "lookalikes": analysis.lookalikes,
                "email_auth": analysis.email_auth,
                "exposure": analysis.exposure,
                "discovery": analysis.discovery,
                "sources": list(analysis.sources),
                "errors": list(analysis.errors),
            })
        if live_domains:
            from .live_specialists import (LiveCheckContext,
                                           live_denied_metadata)
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_osint_defense_live(
                    domains=live_domains,
                    owned_domains=owned,
                    ct_endpoint=ct_endpoint,
                    ctx=live_ctx,
                )
                findings.extend(live_result.findings)
                meta["live"] = live_result.metadata.get("live") or {}
            except Exception as exc:  # rails denial recorded, not a crash
                meta["live"] = live_denied_metadata(
                    "osint_defense", "live_osint_defense",
                    live_domains, exc, live_ctx)
        meta.setdefault("summary", {"findings": len(findings), "tier": TIER})
        scan = ScanResult(
            scanner_name="osint_defense",
            description=self.description,
            findings=findings,
            metadata=meta,
        )
        scan.scan_time = time.time() - start
        return scan


# ---------------------------------------------------------------------------
# Authorized live DNS + CT checks (bounded, allowlisted, dry-run default)
# ---------------------------------------------------------------------------

LIVE_CHECK_IDS = (
    "osint_defense.live.ct_lookalike_domain",
    "osint_defense.live.ct_sensitive_subdomain",
    "osint_defense.live.ct_wildcard_cert",
    "osint_defense.live.ct_unauthorized_issuer",
    "osint_defense.live.dns_caa_missing",
    "osint_defense.live.dns_dangling_cname",
    "osint_defense.live.dns_spf_permissive",
    "osint_defense.live.dns_dmarc_unenforced",
)

_SENSITIVE_CT_LABELS = (
    "admin", "staging", "stage", "dev", "internal", "intranet",
    "jenkins", "gitlab", "vpn", "vault", "grafana", "kibana",
    "debug", "preprod", "uat", "phpmyadmin", "db", "corp",
)


def _ct_names_from_entries(entries: List[Dict[str, Any]]) -> List[str]:
    names: List[str] = []
    seen = set()
    for entry in entries:
        raw_vals = [str(entry.get("common_name") or "")]
        nv = entry.get("name_value")
        if isinstance(nv, list):
            raw_vals.extend(str(x) for x in nv)
        elif nv:
            raw_vals.extend(str(nv).splitlines())
        for raw in raw_vals:
            clean = raw.strip().lower().rstrip(".")
            if not clean or clean in seen:
                continue
            seen.add(clean)
            names.append(clean)
            if len(names) >= 1000:
                return names
    return names


def analyze_osint_defense_live(
    domains: Sequence[str] = (),
    *,
    owned_domains: Sequence[str] = (),
    ct_endpoint: str = "",
    expected_issuers: Sequence[str] = (),
    ctx: Any = None,
    dns_resolver: Any = None,
    transport: Any = None,
) -> ScanResult:
    """Authorized live DNS + CT log exposure/impersonation checks.

    Dry-run by default: plans every DNS and CT HTTP GET request and audits
    the decision without sending traffic until ``ctx.execute`` is True.
    """
    from .live_email_osint import (
        LiveProtocolChecker,
        build_ct_query_url,
        normalize_live_domain,
        parse_ct_entries,
    )
    from .live_specialists import LiveCheckContext, normalize_live_target

    live_ctx = ctx or LiveCheckContext()
    norm_domains = list(dict.fromkeys(
        normalize_live_domain(d) for d in (domains or []) if str(d or "").strip()
    ))
    owned = [normalize_domain(d) for d in (owned_domains or norm_domains)
             if normalize_domain(d)]
    ct_base = normalize_live_target(ct_endpoint) if str(
        ct_endpoint or "").strip() else ""
    issuers_norm = [str(i).strip().lower() for i in (expected_issuers or [])
                    if str(i).strip()]

    hosts_to_check = list(norm_domains)
    planned: List[str] = []
    ct_urls: Dict[str, str] = {}
    for dom in norm_domains:
        planned.extend([
            f"DNS CAA {dom}",
            f"DNS CNAME {dom}",
            f"DNS TXT {dom}",
            f"DNS TXT _dmarc.{dom}",
        ])
        if ct_base:
            ct_url = build_ct_query_url(ct_base, dom)
            ct_urls[dom] = ct_url
            planned.append(f"GET {ct_url}")
    if ct_base:
        hosts_to_check.append(ct_base)

    checker = LiveProtocolChecker(
        "osint_defense", "live_osint_defense", live_ctx,
        dns_resolver=dns_resolver, transport=transport,
    )
    checker.prepare(norm_domains, hosts_to_check, planned)
    started = time.time()
    findings: List[Finding] = []

    for dom in norm_domains:
        if live_ctx.dry_run:
            continue
        caa_vals = checker.query_dns(dom, "CAA")
        if caa_vals is not None and not caa_vals:
            findings.append(checker.finding(
                Severity.LOW, "osint_defense.live.dns_caa_missing",
                f"No CAA record published for {dom}",
                "Without a CAA record any public CA may issue certificates "
                "for this domain.",
                url=f"dns://{dom}", evidence=f"domain={dom} caa=none",
                remediation="Publish CAA issue/issuewild records restricting "
                            "authorised certificate authorities."))

        cname_vals = checker.query_dns(dom, "CNAME") or []
        for cname in cname_vals[:3]:
            target = normalize_domain(cname)
            if not target:
                continue
            a_vals = checker.query_dns(target, "A")
            aaaa_vals = checker.query_dns(target, "AAAA")
            if a_vals is not None and aaaa_vals is not None and \
                    not a_vals and not aaaa_vals:
                findings.append(checker.finding(
                    Severity.MEDIUM, "osint_defense.live.dns_dangling_cname",
                    f"Dangling CNAME target for {dom}: {target}",
                    f"Live CNAME for {dom} points to {target}, which returned "
                    "no A or AAAA records (potential subdomain takeover).",
                    url=f"dns://{dom}",
                    evidence=f"domain={dom} cname={target}",
                    remediation="Remove the stale CNAME or reclaim the "
                                "target resource."))

        txt_vals = checker.query_dns(dom, "TXT") or []
        if any(re.search(r"(?<!\S)\+?all(?!\S)", v.lower())
               for v in txt_vals if v.lower().startswith("v=spf1")):
            findings.append(checker.finding(
                Severity.HIGH, "osint_defense.live.dns_spf_permissive",
                f"Permissive SPF (+all) on live domain {dom}",
                "Live SPF TXT record authorises any IP address to spoof "
                f"mail as {dom}.",
                url=f"dns://{dom}", evidence=f"domain={dom} spf=+all",
                remediation=_REMEDIATION["mail"]))

        dmarc_vals = checker.query_dns(f"_dmarc.{dom}", "TXT")
        if dmarc_vals is not None:
            dmarc_txt = [v for v in dmarc_vals
                         if v.lower().startswith("v=dmarc1")]
            if not dmarc_txt or any(
                    (_tags(v).get("p") or "").lower() == "none"
                    for v in dmarc_txt):
                findings.append(checker.finding(
                    Severity.MEDIUM, "osint_defense.live.dns_dmarc_unenforced",
                    f"DMARC missing or p=none on live domain {dom}",
                    "Live DMARC record is absent or monitor-only (p=none), "
                    "providing no spoofing enforcement.",
                    url=f"dns://{dom}",
                    evidence=f"domain={dom} dmarc={'missing' if not dmarc_txt else 'p=none'}",
                    remediation=_REMEDIATION["mail"]))

        ct_url = ct_urls.get(dom)
        if ct_url:
            resp = checker.http_get(ct_url)
            if resp is not None and resp.status == 200:
                entries = parse_ct_entries(resp)
                names = _ct_names_from_entries(entries)
                seen_lookalikes = set()
                seen_sensitive = set()
                seen_wildcards = set()
                seen_issuers = set()
                for name in names:
                    is_wildcard = name.startswith("*.")
                    bare = name[2:] if is_wildcard else name
                    if is_wildcard and any(
                            bare == o or bare.endswith("." + o)
                            for o in owned):
                        if name not in seen_wildcards:
                            seen_wildcards.add(name)
                            findings.append(checker.finding(
                                Severity.LOW,
                                "osint_defense.live.ct_wildcard_cert",
                                f"Wildcard certificate observed in CT: {name}",
                                "Wildcard certificates broaden blast radius if "
                                "a private key is compromised.",
                                url=ct_url, evidence=f"ct_name={name}",
                                confidence="POSSIBLE",
                                remediation="Prefer scoped per-service "
                                            "certificates where practical."))
                    if any(bare.endswith("." + o) for o in owned):
                        labels = set()
                        for o in owned:
                            if bare.endswith("." + o):
                                sub = bare[:-(len(o) + 1)]
                                labels.update(
                                    p for p in re.split(r"[.-]", sub) if p)
                        sens_hits = sorted(labels & set(_SENSITIVE_CT_LABELS))
                        if sens_hits and bare not in seen_sensitive:
                            seen_sensitive.add(bare)
                            findings.append(checker.finding(
                                Severity.LOW,
                                "osint_defense.live.ct_sensitive_subdomain",
                                f"Sensitive subdomain exposed in CT: {bare}",
                                "Certificate Transparency logs publicly reveal "
                                f"internal/sensitive naming ({', '.join(sens_hits)}).",
                                url=ct_url,
                                evidence=f"subdomain={bare} tags={','.join(sens_hits)}",
                                remediation="Avoid encoding internal topology "
                                            "in publicly trusted certificate "
                                            "SANs where possible."))
                    else:
                        best = None
                        for own in owned:
                            hit = score_lookalike(own, bare)
                            if best is None or hit["score"] > best["score"]:
                                best = hit
                        if best and best["score"] >= 40 and \
                                bare not in seen_lookalikes:
                            seen_lookalikes.add(bare)
                            sev = (Severity.HIGH if best["score"] >= 80 else
                                   Severity.MEDIUM if best["score"] >= 60 else
                                   Severity.LOW)
                            findings.append(checker.finding(
                                sev, "osint_defense.live.ct_lookalike_domain",
                                f"CT lookalike domain observed: {bare} "
                                f"(score {best['score']})",
                                "Certificate Transparency entry resembles "
                                f"owned domain {best['owned']}: "
                                + "; ".join(best["reasons"]) + ".",
                                url=ct_url,
                                evidence=f"candidate={bare} owned={best['owned']} "
                                         f"score={best['score']}",
                                remediation=_REMEDIATION["domain"]))
                if issuers_norm:
                    for entry in entries:
                        issuer = str(entry.get("issuer_name") or "").strip()
                        if not issuer:
                            continue
                        issuer_low = issuer.lower()
                        if not any(exp in issuer_low for exp in issuers_norm):
                            if issuer not in seen_issuers:
                                seen_issuers.add(issuer)
                                findings.append(checker.finding(
                                    Severity.MEDIUM,
                                    "osint_defense.live.ct_unauthorized_issuer",
                                    f"Unexpected CA issuer in CT for {dom}",
                                    "CT log lists a certificate issued by a CA "
                                    "not in the operator's expected issuer list.",
                                    url=ct_url,
                                    evidence=f"domain={dom} issuer={issuer[:120]}",
                                    remediation="Verify whether issuance was "
                                                "authorised and tighten CAA "
                                                "records."))

    return ScanResult(
        scanner_name="osint_defense",
        description="Authorized live DNS/CT checks "
                    "(observed tier, bounded, dry-run default)",
        scan_time=time.time() - started,
        findings=findings,
        metadata={
            "enabled": True,
            "tier": TIER,
            "live": checker.metadata(),
        },
    )
