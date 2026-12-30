"""Pre-consent differential and consent-flow analysis (Wave 4 privacy depth).

Offline analysis of operator-provided multi-state browser/HAR captures
(``pre_consent``, ``post_reject``, ``post_accept``, ``post_customize``,
``gpc``, ``withdrawn``, ``revisit``).  Nothing is fetched or probed and
no third party is contacted.

Evidence discipline matches ``app.privacy``:
* All findings are ``tier="observed"``, ``category="privacy"``, and
  capped below ``VERIFIED`` (absence claims are ``POSSIBLE``).
* Raw personal data, cookie values, localStorage values, request bodies,
  URL query values, and TCF/GPP consent strings are never stored in
  findings, evidence, metadata, or summaries.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urlparse

from .models import Finding, Severity

MAX_ENTRIES_PER_PHASE = 2000
MAX_COOKIES_PER_PHASE = 500
MAX_STORAGE_KEYS_PER_PHASE = 500
MAX_EVENTS_PER_PHASE = 500
MAX_FINDINGS = 100
MAX_PHASES = 16

CONSENT_FLOW_CHECK_IDS: Tuple[str, ...] = (
    "privacy-pre-consent-tracker-request",
    "privacy-pre-consent-tracking-cookie",
    "privacy-pre-consent-storage-identifier",
    "privacy-pre-consent-pii-egress",
    "privacy-pre-consent-tcf-mismatch",
    "privacy-post-reject-tracker-continues",
    "privacy-post-reject-cookie-persists",
    "privacy-post-reject-storage-persists",
    "privacy-consent-withdrawal-ineffective",
    "privacy-gpc-ignored-in-capture",
    "privacy-consent-accept-reject-asymmetry",
    "privacy-consent-state-not-persisted",
    "privacy-consent-partial-ignored",
    "privacy-consent-event-before-decision",
)

# Canonical phase -> accepted alias tokens (normalized to lowercase snake_case).
_PHASE_ALIASES: Dict[str, Tuple[str, ...]] = {
    "pre_consent": (
        "pre_consent", "preconsent", "before_consent", "initial",
        "baseline", "first_load", "unconsented", "pre",
    ),
    "post_reject": (
        "post_reject", "postreject", "after_reject", "reject", "rejected",
        "declined", "after_decline", "deny", "denied", "essential_only",
        "necessary_only",
    ),
    "post_accept": (
        "post_accept", "postaccept", "after_accept", "accept", "accepted",
        "grant", "granted", "opt_in", "optin",
    ),
    "post_customize": (
        "post_customize", "postcustomize", "custom_consent",
        "partial_consent", "selective_consent", "after_customize",
        "analytics_only", "customize",
    ),
    "gpc": (
        "gpc", "gpc_on", "with_gpc", "global_privacy_control",
        "opt_out_signal", "dnt",
    ),
    "withdrawn": (
        "withdrawn", "after_withdraw", "post_withdraw", "revoked",
        "after_revoke", "consent_withdrawn", "opt_out", "after_opt_out",
        "withdraw",
    ),
    "revisit": (
        "revisit", "reload", "after_reload", "second_visit",
        "subsequent_load",
    ),
}

_ALIAS_TO_PHASE: Dict[str, str] = {
    alias: phase
    for phase, aliases in _PHASE_ALIASES.items()
    for alias in aliases
}

# CMP / consent-infrastructure hosts: loading the CMP itself is NOT tracking.
_CMP_DOMAINS: Tuple[str, ...] = (
    "cdn.cookielaw.org",
    "cdn.onetrust.com",
    "geolocation.onetrust.com",
    "optanon.blob.core.windows.net",
    "consent.cookiebot.com",
    "consentcdn.cookiebot.com",
    "consent.trustarc.com",
    "cdn.didomi.io",
    "sdk.privacy-center.org",
    "app.usercentrics.eu",
    "api.usercentrics.eu",
    "cmp.quantcast.com",
    "quantcast.mgr.consensu.org",
    "cmp.inmobi.com",
    "cdn.iubenda.com",
    "termly.io",
    "cdn-cookieyes.com",
    "log.cookieyes.com",
    "transcend-cdn.com",
    "cdn.privacy-mgmt.com",
)

# Strictly necessary / security / consent-state cookies.
_ESSENTIAL_COOKIES: Set[str] = {
    "optanonconsent", "optanonalertboxclosed", "cookieconsent",
    "cookie_consent", "euconsent-v2", "euconsent", "addtl_consent",
    "usprivacy", "__uspapi", "gpp", "ot_consent", "didomi_token",
    "didomi_dcs", "uc_settings", "uc_user_interaction", "cookieyes-consent",
    "iub_cs", "aws-waf-token", "__cf_bm", "cf_clearance", "csrftoken",
    "csrf_token", "xsrf-token", "sessionid", "phpsessid", "jsessionid",
    "connect.sid", "asp.net_sessionid", "session",
}
_ESSENTIAL_COOKIE_PREFIXES: Tuple[str, ...] = (
    "cmplz_", "cookieconsent", "cookie_consent", "onetrust", "optanon",
    "iub_cs", "didomi_", "csrf", "xsrf", "__host-", "__secure-csrf",
)

_STORAGE_ESSENTIAL_RE = re.compile(
    r"(?i)(?:^|[_.\-])(?:consent|cookie[_ ]?consent|optanon|didomi|i18n|"
    r"locale|lang|language|theme|color[_ ]?mode|dark[_ ]?mode|cart|"
    r"basket|csrf|xsrf|auth[_ ]?state|sidebar|banner[_ ]?dismissed|"
    r"cookieyes|usercentrics|tcf[_ ]?state)(?:$|[_.\-])"
)
_STORAGE_TRACKER_RE = re.compile(
    r"(?i)(?:^|[_.\-])(?:ajs_anonymous_id|ajs_user_id|ajs_|amp_|amplitude|"
    r"_ga|_gid|_gcl|_fbp|_fbc|_hj|hotjar|mixpanel|mp_|rudder_|segment|"
    r"intercom-id|klaviyo|_ttp|ttcsid|_uetsid|_uetvid|_clck|_clsk|"
    r"_rdt_uuid|_scid|_pin_unauth|fs_uid|_fs_|li_fat_id|hubspot|__hs|"
    r"_ym_|_pk_|optimizely|_vwo_|cto_|device_id|visitor_id|anon_id|"
    r"anonymous_id|advertising_id|idfa|gaid|aaid)(?:$|[_.\-])"
)

_AD_DOMAINS: Tuple[str, ...] = (
    "doubleclick.net", "googleadservices.com", "connect.facebook.net",
    "facebook.net", "analytics.tiktok.com", "snap.licdn.com",
    "px.ads.linkedin.com", "ct.pinterest.com", "tr.snapchat.com",
    "alb.reddit.com", "bat.bing.com", "criteo.com", "quantserve.com",
    "scorecardresearch.com", "static.ads-twitter.com", "analytics.twitter.com",
    "adsrvr.org", "adnxs.com", "demdex.net", "omtrdc.net",
)
_AD_COOKIES: Tuple[str, ...] = (
    "_fbp", "_fbc", "fr", "_gcl_au", "_gcl_aw", "ide", "test_cookie",
    "_ttp", "ttcsid", "li_fat_id", "_pin_unauth", "_scid", "_sc_at",
    "_rdt_uuid", "cto_bundle", "_uetsid", "_uetvid", "muid", "__qca",
    "personalization_id", "mbox", "s_vi",
)
_ANALYTICS_DOMAINS: Tuple[str, ...] = (
    "google-analytics.com", "analytics.google.com", "cdn.amplitude.com",
    "amplitude.com", "cdn.mxpnl.com", "mixpanel.com", "static.hotjar.com",
    "hotjar.com", "clarity.ms", "fullstory.com", "cdn.heapanalytics.com",
    "cdn.lr-ingest.io", "logrocket.com", "cdn.segment.com", "api.segment.io",
)

_CONSENT_DENY_FIELDS = (
    "ad_storage", "analytics_storage", "ad_user_data", "ad_personalization",
)
_GPC_DENY_FIELDS = ("ad_storage", "ad_user_data", "ad_personalization")


def _priv():
    """Lazy import of app.privacy helpers to avoid circular imports."""
    from . import privacy as _p
    return _p


def _norm_key(name: str) -> str:
    return re.sub(r"[\s\-]+", "_", str(name or "").strip().lower()).strip("_")


def _canonical_phase(name: str) -> Optional[str]:
    norm = _norm_key(name)
    if norm in _ALIAS_TO_PHASE:
        return _ALIAS_TO_PHASE[norm]
    # Stem matching for filenames like "pre_consent.har.json" or "01-after-reject.har".
    stem = re.sub(r"\.(?:har|json|txt|log)$", "", norm)
    stem = re.sub(r"\.(?:har|json)$", "", stem)
    if stem in _ALIAS_TO_PHASE:
        return _ALIAS_TO_PHASE[stem]
    # Strip leading numeric ordering prefix like "01_".
    stripped = re.sub(r"^\d+_", "", stem)
    if stripped in _ALIAS_TO_PHASE:
        return _ALIAS_TO_PHASE[stripped]
    for alias, phase in sorted(_ALIAS_TO_PHASE.items(),
                               key=lambda kv: -len(kv[0])):
        if len(alias) >= 4 and re.search(rf"(?:^|_){re.escape(alias)}(?:_|$)", stem):
            return phase
    return None


def _is_host_match(host: str, domain: str) -> bool:
    h = host.lower().rstrip(".")
    d = domain.lower().rstrip(".")
    return h == d or h.endswith("." + d)


def _is_cmp_host(host: str) -> bool:
    return any(_is_host_match(host, d) for d in _CMP_DOMAINS)


def _is_first_party(host: str, site_domain: str) -> bool:
    if not site_domain or not host:
        return False
    return _is_host_match(host, site_domain.removeprefix("www."))


def _domain_vendor(host: str) -> str:
    p = _priv()
    for domain, vendor in p._TRACKER_DOMAINS.items():
        if _is_host_match(host, domain):
            return vendor
    return ""


def _domain_category(host: str) -> str:
    if any(_is_host_match(host, d) for d in _AD_DOMAINS):
        return "advertising"
    if any(_is_host_match(host, d) for d in _ANALYTICS_DOMAINS):
        return "analytics"
    if _domain_vendor(host):
        return "analytics"
    return ""


def _cookie_category(name: str) -> str:
    low = name.strip().lower()
    if any(low == c or (c.endswith("_") and low.startswith(c))
           for c in _AD_COOKIES):
        return "advertising"
    if _priv()._tracker_vendor(low):
        return "analytics"
    return ""


def _is_essential_cookie(name: str) -> bool:
    low = name.strip().lower()
    if low in _ESSENTIAL_COOKIES:
        return True
    return any(low.startswith(pref) for pref in _ESSENTIAL_COOKIE_PREFIXES)


def _is_tracking_storage_key(key: str) -> bool:
    text = str(key or "").strip()
    if not text or _STORAGE_ESSENTIAL_RE.search(text):
        return False
    return bool(_STORAGE_TRACKER_RE.search(text))


def _is_cookieless_ping(url: str, req_cookies: Set[str]) -> bool:
    """Google Consent Mode v2 cookieless ping (gcs=G100, no tracker cookies)."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    if not any(_is_host_match(host, d) for d in (
        "google-analytics.com", "analytics.google.com",
        "googletagmanager.com", "doubleclick.net",
    )):
        return False
    params = dict((k.lower(), v) for k, v in parse_qsl(parsed.query, keep_blank_values=True))
    gcs = params.get("gcs", "").upper()
    if gcs != "G100":
        return False
    # If any non-essential tracker cookie rides along, it is NOT cookieless.
    if any(not _is_essential_cookie(c) and _priv()._tracker_vendor(c)
           for c in req_cookies):
        return False
    return True


def _is_deletion_cookie_header(value: str) -> bool:
    low = str(value or "").lower()
    m = re.search(r"max-age\s*=\s*(-?\d+)", low)
    if m and int(m.group(1)) <= 0:
        return True
    m = re.search(r"expires\s*=\s*[^;]*?(\d{4})", low)
    if m and int(m.group(1)) <= 1970:
        return True
    return False


def _cookie_dict_deleted(item: Dict[str, Any]) -> bool:
    for key in ("max_age", "max-age", "maxAge"):
        if key in item and item[key] is not None:
            try:
                if float(item[key]) <= 0:
                    return True
            except (TypeError, ValueError):
                pass
    for key in ("expires_days", "lifetime_days"):
        if key in item and item[key] is not None:
            try:
                if float(item[key]) <= 0:
                    return True
            except (TypeError, ValueError):
                pass
    exp = item.get("expires")
    if isinstance(exp, str):
        m = re.search(r"(\d{4})", exp)
        if m and int(m.group(1)) <= 1970:
            return True
    if item.get("deleted") is True or item.get("cleared") is True:
        return True
    return False


def _parse_cookie_name_from_set_cookie(raw: str) -> str:
    text = str(raw or "").strip()
    if "=" not in text:
        return ""
    return text.split("=", 1)[0].strip()


def _parse_cookie_header_names(raw: str) -> Set[str]:
    names: Set[str] = set()
    for part in str(raw or "").split(";"):
        if "=" in part:
            name = part.split("=", 1)[0].strip()
            if name:
                names.add(name)
    return names


def _extract_pii_fields(url: str, query_items: Sequence[Any], post_text: str) -> Set[str]:
    p = _priv()
    fields: Set[str] = set()
    ef = p._EGRESS_FIELDS
    try:
        parsed = urlparse(url)
        for k, _v in parse_qsl(parsed.query, keep_blank_values=False):
            kl = k.strip().lower()
            if kl in ef:
                fields.add(ef[kl])
    except ValueError:
        pass
    for item in query_items or ():
        if isinstance(item, dict):
            kl = str(item.get("name", "")).strip().lower()
            if kl in ef and str(item.get("value", "")).strip():
                fields.add(ef[kl])
    if post_text:
        text = str(post_text)[:16384].strip()
        if text.startswith("{"):
            try:
                body = json.loads(text)
            except (ValueError, RecursionError):
                body = None
            if isinstance(body, dict):
                stack: List[Tuple[dict, int]] = [(body, 0)]
                seen = 0
                while stack and seen < 200:
                    cur, depth = stack.pop()
                    if depth > 6:
                        continue
                    for k, v in list(cur.items())[:100]:
                        seen += 1
                        kl = str(k).strip().lower()
                        if kl in ef and v not in (None, "", [], {}):
                            fields.add(ef[kl])
                        if isinstance(v, dict):
                            stack.append((v, depth + 1))
        else:
            for k, _v in parse_qsl(text, keep_blank_values=False):
                kl = k.strip().lower()
                if kl in ef:
                    fields.add(ef[kl])
    return fields


def _to_timestamp(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            return float(text)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            return None
    return None


@dataclass
class _PhaseCapture:
    phase: str
    tracker_requests: Dict[str, Dict[str, str]] = field(default_factory=dict)  # host -> {vendor, category}
    pii_egress: Dict[str, Set[str]] = field(default_factory=dict)  # host -> {field_names}
    active_cookies: Dict[str, Dict[str, str]] = field(default_factory=dict)  # lower_name -> {name, vendor, category, domain}
    deleted_cookies: Set[str] = field(default_factory=set)
    storage_keys: Dict[str, str] = field(default_factory=dict)  # key -> store_name
    consent_state: Dict[str, Any] = field(default_factory=dict)
    tcf_strings: List[str] = field(default_factory=list)
    gpc_header_seen: bool = False
    banner: Dict[str, Any] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)
    accepted_categories: Set[str] = field(default_factory=set)
    denied_categories: Set[str] = field(default_factory=set)
    raw_requests: int = 0
    cookieless_pings: int = 0


def _collect_headers(headers: Any) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(headers, list):
        for item in headers[:200]:
            if isinstance(item, dict) and "name" in item:
                out.append((str(item.get("name", "")).lower(),
                            str(item.get("value", ""))))
    elif isinstance(headers, dict):
        for k, v in list(headers.items())[:200]:
            out.append((str(k).lower(), str(v)))
    return out


def _record_cookie(cap: _PhaseCapture, name: str, domain: str,
                   site_domain: str, deleted: bool = False) -> None:
    clean_name = str(name or "").strip()
    if not clean_name:
        return
    low = clean_name.lower()
    if deleted:
        cap.deleted_cookies.add(low)
        cap.active_cookies.pop(low, None)
        return
    if _is_essential_cookie(clean_name):
        return
    p = _priv()
    vendor = p._tracker_vendor(low)
    dom = str(domain or "").lstrip(".").lower()
    third_party = bool(dom and site_domain and not _is_first_party(dom, site_domain))
    if not vendor and not third_party:
        return
    if len(cap.active_cookies) >= MAX_COOKIES_PER_PHASE:
        return
    if low in cap.deleted_cookies:
        cap.deleted_cookies.discard(low)
    cap.active_cookies[low] = {
        "name": clean_name[:80],
        "vendor": vendor or "third-party",
        "category": _cookie_category(low) or "advertising",
        "domain": dom[:120],
    }


def _parse_entry(cap: _PhaseCapture, entry: Dict[str, Any],
                 site_domain: str) -> None:
    req = entry.get("request") if isinstance(entry.get("request"), dict) else entry
    resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
    url = str(req.get("url") or "").strip()
    if not url:
        return
    cap.raw_requests += 1
    try:
        parsed = urlparse(url)
    except ValueError:
        return
    host = (parsed.hostname or "").lower()
    req_headers = _collect_headers(req.get("headers"))
    resp_headers = _collect_headers(resp.get("headers"))

    req_cookie_names: Set[str] = set()
    for hname, hval in req_headers:
        if hname == "sec-gpc" and hval.strip() in ("1", "true", "yes"):
            cap.gpc_header_seen = True
        elif hname == "cookie":
            req_cookie_names.update(_parse_cookie_header_names(hval))
    for rc in (req.get("cookies") if isinstance(req.get("cookies"), list) else ())[:MAX_COOKIES_PER_PHASE]:
        if isinstance(rc, dict) and rc.get("name"):
            req_cookie_names.add(str(rc["name"]))

    # Response Set-Cookie headers & cookies list.
    for hname, hval in resp_headers:
        if hname == "set-cookie":
            cname = _parse_cookie_name_from_set_cookie(hval)
            deleted = _is_deletion_cookie_header(hval)
            m = re.search(r"(?i)domain\s*=\s*\.?([\w.\-]+)", hval)
            cdom = m.group(1) if m else host
            _record_cookie(cap, cname, cdom, site_domain, deleted=deleted)
    for cc in (resp.get("cookies") if isinstance(resp.get("cookies"), list) else ())[:MAX_COOKIES_PER_PHASE]:
        if isinstance(cc, dict) and cc.get("name"):
            _record_cookie(cap, str(cc["name"]), str(cc.get("domain") or host),
                           site_domain, deleted=_cookie_dict_deleted(cc))

    # Skip CMP & first-party hosts for tracker-request / egress checks.
    if not host or _is_cmp_host(host) or _is_first_party(host, site_domain):
        return

    vendor = _domain_vendor(host)
    if vendor:
        if _is_cookieless_ping(url, req_cookie_names):
            cap.cookieless_pings += 1
        else:
            cap.tracker_requests.setdefault(host, {
                "vendor": vendor,
                "category": _domain_category(host) or "analytics",
            })

    # Third-party PII egress (never store raw values).
    post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
    post_text = str(post_data.get("text") or req.get("body") or "")
    qitems = req.get("queryString") if isinstance(req.get("queryString"), list) else ()
    fields = _extract_pii_fields(url, qitems, post_text)
    if fields and (vendor or (site_domain and not _is_first_party(host, site_domain))):
        cap.pii_egress.setdefault(host, set()).update(fields)


def _parse_phase_capture(phase: str, data: Any, site_domain: str) -> Optional[_PhaseCapture]:
    if not isinstance(data, dict):
        return None
    cap = _PhaseCapture(phase=phase)

    # Entries from HAR 1.2 or simplified requests list.
    entries: List[Any] = []
    log_obj = data.get("log")
    if isinstance(log_obj, dict) and isinstance(log_obj.get("entries"), list):
        entries.extend(log_obj["entries"][:MAX_ENTRIES_PER_PHASE])
    if isinstance(data.get("entries"), list):
        entries.extend(data["entries"][:MAX_ENTRIES_PER_PHASE])
    if isinstance(data.get("requests"), list):
        entries.extend(data["requests"][:MAX_ENTRIES_PER_PHASE])
    for entry in entries[:MAX_ENTRIES_PER_PHASE]:
        if isinstance(entry, dict):
            _parse_entry(cap, entry, site_domain)

    # Cookies list.
    cookies_obj = data.get("cookies")
    if isinstance(cookies_obj, list):
        for item in cookies_obj[:MAX_COOKIES_PER_PHASE]:
            if isinstance(item, dict) and item.get("name"):
                _record_cookie(
                    cap, str(item["name"]),
                    str(item.get("domain") or ""),
                    site_domain,
                    deleted=_cookie_dict_deleted(item),
                )
            elif isinstance(item, str):
                cname = _parse_cookie_name_from_set_cookie(item)
                deleted = _is_deletion_cookie_header(item)
                m = re.search(r"(?i)domain\s*=\s*\.?([\w.\-]+)", item)
                _record_cookie(cap, cname, m.group(1) if m else "",
                               site_domain, deleted=deleted)

    # Storage keys (localStorage / sessionStorage / indexedDB).
    for store_key in ("local_storage", "localStorage", "session_storage",
                      "sessionStorage", "indexeddb", "indexedDB"):
        store = data.get(store_key)
        if isinstance(store, dict):
            for k in list(store.keys())[:MAX_STORAGE_KEYS_PER_PHASE]:
                if _is_tracking_storage_key(k):
                    cap.storage_keys[str(k)[:100]] = store_key
        elif isinstance(store, list):
            for item in store[:MAX_STORAGE_KEYS_PER_PHASE]:
                name = item.get("name") if isinstance(item, dict) else item
                if isinstance(name, str) and _is_tracking_storage_key(name):
                    cap.storage_keys[name[:100]] = store_key

    # Consent state & TCF strings (keep raw TCF string only in memory).
    cstate = data.get("consent_state")
    if isinstance(cstate, dict):
        for k, v in list(cstate.items())[:100]:
            kl = _norm_key(k)
            if kl in ("tc_string", "tcf_string", "euconsent_v2") and isinstance(v, str):
                cap.tcf_strings.append(v.strip())
            elif kl in ("gpp_string", "consent_string"):
                continue  # never persist raw consent strings
            else:
                cap.consent_state[kl] = v
    for raw_k in ("tc_string", "tcf_string", "euconsent-v2"):
        if isinstance(data.get(raw_k), str) and data[raw_k].strip():
            cap.tcf_strings.append(data[raw_k].strip())

    # Banner / UI metadata.
    banner = data.get("banner") or data.get("ui")
    if isinstance(banner, dict):
        cap.banner = {
            _norm_key(k): v for k, v in list(banner.items())[:50]
            if isinstance(v, (bool, int, float, str)) or v is None
        }

    # Chronological consent events.
    events = data.get("consent_events") or data.get("events") or data.get("timeline")
    if isinstance(events, list):
        for ev in events[:MAX_EVENTS_PER_PHASE]:
            if isinstance(ev, dict):
                etype = _norm_key(ev.get("type") or ev.get("event") or ev.get("action") or "")
                if not etype:
                    continue
                cap.events.append({
                    "type": etype,
                    "state": str(ev.get("state") or "").strip().lower(),
                    "vendor": str(ev.get("vendor") or "").strip()[:80],
                    "ts": _to_timestamp(ev.get("ts") if "ts" in ev else ev.get("timestamp")),
                })

    # Partial / customized consent categories.
    for key, target in (("accepted_categories", cap.accepted_categories),
                        ("denied_categories", cap.denied_categories)):
        vals = data.get(key)
        if isinstance(vals, (list, tuple, set)):
            for v in list(vals)[:50]:
                if isinstance(v, str):
                    target.add(_norm_key(v))

    return cap


def _extract_site_domain(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    for key in ("site_domain", "domain", "hostname", "host"):
        val = data.get(key)
        if isinstance(val, str) and "." in val:
            return val.strip().lower().removeprefix("www.")
    url = data.get("url")
    if isinstance(url, str) and "://" in url:
        try:
            host = (urlparse(url).hostname or "").lower()
            if host:
                return host.removeprefix("www.")
        except ValueError:
            pass
    return ""


def _extract_phases(data: Any) -> Tuple[Dict[str, _PhaseCapture], str]:
    """Extract canonical phase captures from a bundle dict or JSON string."""
    if isinstance(data, str):
        text = data.strip()
        if not text.startswith("{"):
            return {}, ""
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            return {}, ""
        data = parsed
    if not isinstance(data, dict):
        return {}, ""

    site_domain = _extract_site_domain(data)
    container: Dict[str, Any] = data
    for wrapper in ("consent_flow", "captures", "states"):
        sub = data.get(wrapper)
        if isinstance(sub, dict):
            site_domain = site_domain or _extract_site_domain(sub)
            container = sub
            break

    phases: Dict[str, _PhaseCapture] = {}
    for list_key in ("sessions", "phases"):
        items = data.get(list_key)
        if isinstance(items, list):
            for item in items[:MAX_PHASES]:
                if isinstance(item, dict):
                    pname = _canonical_phase(
                        str(item.get("phase") or item.get("state") or item.get("name") or "")
                    )
                    if pname and pname not in phases:
                        cap = _parse_phase_capture(pname, item, site_domain)
                        if cap is not None:
                            phases[pname] = cap

    for key, val in list(container.items())[:64]:
        pname = _canonical_phase(key)
        if not pname or pname in phases or not isinstance(val, dict):
            continue
        cap = _parse_phase_capture(pname, val, site_domain)
        if cap is not None:
            phases[pname] = cap

    return phases, site_domain


def _make_finding(sev: Severity, area: str, kind: str, title: str,
                  description: str, *, evidence: str = "",
                  confidence: str = "LIKELY", source: str = "provided",
                  **meta: Any) -> Finding:
    p = _priv()
    f = p._finding(
        sev, area, kind, title, description,
        evidence=evidence, confidence=confidence,
        source=source, line_no=0, check_id=kind, **meta,
    )
    f.metadata["check_id"] = kind
    return f


def _evaluate_phases(phases: Dict[str, _PhaseCapture],
                     source: str = "provided",
                     differential_only: bool = False) -> Tuple[List[Finding], Dict[str, Any]]:
    if not phases:
        return [], {}
    p = _priv()
    findings: List[Finding] = []
    pre = phases.get("pre_consent")
    rej = phases.get("post_reject")
    acc = phases.get("post_accept")
    wdr = phases.get("withdrawn")
    gpc = phases.get("gpc")
    rev = phases.get("revisit")
    cus = phases.get("post_customize")

    def add(sev, area, cid, title, desc, *, evidence="", confidence="LIKELY", **meta):
        findings.append(_make_finding(
            sev, area, cid, title, desc,
            evidence=evidence, confidence=confidence, source=source, **meta,
        ))

    # --- 1. Pre-consent checks ---
    if pre is not None:
        if pre.tracker_requests:
            domains = sorted(pre.tracker_requests)
            vendors = sorted({v["vendor"] for v in pre.tracker_requests.values()})
            add(
                Severity.HIGH, "cookies", "privacy-pre-consent-tracker-request",
                "Third-party tracker request fired before consent",
                f"The pre-consent capture contains {len(domains)} third-party "
                f"tracker host(s) ({', '.join(vendors[:6])}) contacted before "
                "any user consent decision (cookieless Consent Mode pings and "
                "CMP hosts are excluded).",
                evidence=f"phase=pre_consent hosts={', '.join(domains[:6])}",
                phase="pre_consent",
                domains=domains[:20],
                vendors=vendors[:20],
            )
        if pre.active_cookies:
            names = sorted(v["name"] for v in pre.active_cookies.values())
            vendors = sorted({v["vendor"] for v in pre.active_cookies.values()})
            add(
                Severity.HIGH, "cookies", "privacy-pre-consent-tracking-cookie",
                "Tracking cookie set before consent",
                f"The pre-consent capture sets {len(names)} non-essential "
                f"tracking/third-party cookie(s) ({', '.join(names[:8])}) "
                "before any user consent action (values not stored).",
                evidence=f"phase=pre_consent cookies={', '.join(names[:8])}",
                phase="pre_consent",
                cookies=names[:20],
                vendors=vendors[:20],
            )
        if pre.storage_keys:
            keys = sorted(pre.storage_keys)
            add(
                Severity.MEDIUM, "cookies", "privacy-pre-consent-storage-identifier",
                "Tracking storage identifier written before consent",
                f"The pre-consent capture writes {len(keys)} non-essential "
                f"tracking/identifier key(s) ({', '.join(keys[:8])}) to web "
                "storage before user consent (values not stored).",
                evidence=f"phase=pre_consent storage_keys={', '.join(keys[:8])}",
                phase="pre_consent",
                storage_keys=keys[:20],
            )
        if pre.pii_egress:
            domains = sorted(pre.pii_egress)
            all_fields = sorted({fld for fset in pre.pii_egress.values() for fld in fset})
            add(
                Severity.HIGH, "pii", "privacy-pre-consent-pii-egress",
                "Personal data sent to third party before consent",
                f"The pre-consent capture transmits personal-data fields "
                f"({', '.join(all_fields[:10])}) to third-party host(s) "
                f"({', '.join(domains[:6])}) before any user consent action "
                "(values masked/omitted).",
                evidence=f"phase=pre_consent hosts={', '.join(domains[:6])} fields={', '.join(all_fields[:10])}",
                phase="pre_consent",
                destination_domains=domains[:20],
                fields=all_fields[:20],
            )
        if not differential_only and pre.tcf_strings:
            has_activity = bool(pre.tracker_requests or pre.active_cookies)
            for tc in pre.tcf_strings:
                parsed = p.parse_tcf_string(tc)
                if not parsed:
                    continue
                purposes = parsed.get("purposes_consented") or []
                if 1 in purposes:
                    add(
                        Severity.HIGH, "cookies", "privacy-pre-consent-tcf-mismatch",
                        "Pre-consent TCF string records consent before interaction",
                        "The pre-consent capture carries a TCF v2 string with "
                        "purpose 1 (store/access information) already consented "
                        "before any user action (raw string not stored).",
                        evidence="phase=pre_consent tcf purpose_1=consented",
                        phase="pre_consent",
                        purposes_consented=purposes[:24],
                        vendors_consented=parsed.get("vendors_consented", 0),
                    )
                    break
                if has_activity and 1 not in purposes:
                    add(
                        Severity.HIGH, "cookies", "privacy-pre-consent-tcf-mismatch",
                        "Pre-consent trackers fired despite TCF purpose 1 denied",
                        "The pre-consent capture records TCF v2 purpose 1 as "
                        "not consented, yet third-party trackers or tracking "
                        "cookies are active (raw string not stored).",
                        evidence="phase=pre_consent tcf purpose_1=denied with active trackers",
                        phase="pre_consent",
                        purposes_consented=purposes[:24],
                        vendors_consented=parsed.get("vendors_consented", 0),
                    )
                    break

    # --- 2. Post-reject differential checks ---
    continuing_trackers: List[str] = []
    continuing_cookies: List[str] = []
    continuing_storage: List[str] = []
    if rej is not None:
        if rej.tracker_requests:
            continuing_trackers = sorted(rej.tracker_requests)
            vendors = sorted({v["vendor"] for v in rej.tracker_requests.values()})
            baseline = set(pre.tracker_requests) if pre else set()
            if acc:
                baseline |= set(acc.tracker_requests)
            persisted = sorted(set(continuing_trackers) & baseline)
            add(
                Severity.HIGH, "cookies", "privacy-post-reject-tracker-continues",
                "Tracker requests continue after rejecting consent",
                f"After rejecting consent, {len(continuing_trackers)} third-party "
                f"tracker host(s) ({', '.join(vendors[:6])}) remain active or "
                f"fire ({len(persisted)} persisted from baseline/accept).",
                evidence=f"phase=post_reject hosts={', '.join(continuing_trackers[:6])}",
                phase="post_reject",
                domains=continuing_trackers[:20],
                vendors=vendors[:20],
                persisted_count=len(persisted),
            )
        if rej.active_cookies:
            continuing_cookies = sorted(v["name"] for v in rej.active_cookies.values())
            vendors = sorted({v["vendor"] for v in rej.active_cookies.values()})
            add(
                Severity.HIGH, "cookies", "privacy-post-reject-cookie-persists",
                "Tracking cookies persist or are set after reject",
                f"After rejecting consent, {len(continuing_cookies)} non-essential "
                f"tracking cookie(s) ({', '.join(continuing_cookies[:8])}) remain "
                "active or are newly set (values not stored).",
                evidence=f"phase=post_reject cookies={', '.join(continuing_cookies[:8])}",
                phase="post_reject",
                cookies=continuing_cookies[:20],
                vendors=vendors[:20],
            )
        if rej.storage_keys:
            continuing_storage = sorted(rej.storage_keys)
            add(
                Severity.MEDIUM, "cookies", "privacy-post-reject-storage-persists",
                "Tracking storage identifiers persist after reject",
                f"After rejecting consent, {len(continuing_storage)} non-essential "
                f"tracking storage key(s) ({', '.join(continuing_storage[:8])}) "
                "persist or are newly written (values not stored).",
                evidence=f"phase=post_reject storage_keys={', '.join(continuing_storage[:8])}",
                phase="post_reject",
                storage_keys=continuing_storage[:20],
            )

    if differential_only:
        summary = _build_summary(
            phases, continuing_trackers, continuing_cookies,
            continuing_storage, gpc_ignored=False,
        )
        return p._dedupe(findings)[:MAX_FINDINGS], summary

    # --- 3. Consent withdrawal check ---
    if wdr is not None:
        still_granted = [
            k for k in _CONSENT_DENY_FIELDS
            if str(wdr.consent_state.get(k, "")).lower() == "granted"
        ]
        if wdr.tracker_requests or wdr.active_cookies or still_granted:
            reasons: List[str] = []
            if wdr.tracker_requests:
                reasons.append(f"{len(wdr.tracker_requests)} tracker host(s) active")
            if wdr.active_cookies:
                reasons.append(f"{len(wdr.active_cookies)} tracking cookie(s) active")
            if still_granted:
                reasons.append(f"consent still granted for {', '.join(still_granted)}")
            add(
                Severity.HIGH, "rights", "privacy-consent-withdrawal-ineffective",
                "Consent withdrawal did not stop tracking",
                f"In the post-withdrawal capture, revocation appears ineffective: "
                f"{'; '.join(reasons)}.",
                evidence=f"phase=withdrawn {'; '.join(reasons)}",
                phase="withdrawn",
                domains=sorted(wdr.tracker_requests)[:20],
                cookies=sorted(v["name"] for v in wdr.active_cookies.values())[:20],
                still_granted=still_granted,
            )

    # --- 4. GPC capture check ---
    gpc_ignored = False
    if gpc is not None:
        ad_domains = sorted(
            h for h, info in gpc.tracker_requests.items()
            if info.get("category") == "advertising"
        )
        ad_cookies = sorted(
            v["name"] for v in gpc.active_cookies.values()
            if v.get("category") == "advertising"
        )
        gpc_still_granted = [
            k for k in _GPC_DENY_FIELDS
            if str(gpc.consent_state.get(k, "")).lower() == "granted"
        ]
        explicit_ignored = gpc.consent_state.get("gpc_honored") is False or \
            gpc.consent_state.get("gpc_honoured") is False
        if ad_domains or ad_cookies or gpc_still_granted or explicit_ignored:
            gpc_ignored = True
            parts: List[str] = []
            if ad_domains:
                parts.append(f"ad trackers active ({', '.join(ad_domains[:5])})")
            if ad_cookies:
                parts.append(f"ad cookies active ({', '.join(ad_cookies[:5])})")
            if gpc_still_granted:
                parts.append(f"flags still granted ({', '.join(gpc_still_granted)})")
            if explicit_ignored:
                parts.append("gpc_honored=false")
            add(
                Severity.HIGH, "rights", "privacy-gpc-ignored-in-capture",
                "Global Privacy Control signal ignored in capture",
                f"In the GPC capture (Sec-GPC: 1), ad/sharing signals were not "
                f"suppressed: {'; '.join(parts)}.",
                evidence=f"phase=gpc {'; '.join(parts)}",
                phase="gpc",
                ad_domains=ad_domains[:20],
                ad_cookies=ad_cookies[:20],
                still_granted=gpc_still_granted,
            )

    # --- 5. Accept/reject UI symmetry check ---
    ui_cap = pre if (pre is not None and pre.banner) else next(
        (c for c in phases.values() if c.banner), None
    )
    if ui_cap is not None:
        b = ui_cap.banner
        issues: List[str] = []
        if b.get("accept_button_present") is True and b.get("reject_button_present") is False:
            issues.append("reject button absent on primary banner")
        ac = b.get("accept_clicks")
        rc = b.get("reject_clicks")
        if isinstance(ac, (int, float)) and isinstance(rc, (int, float)) and rc > ac:
            issues.append(f"reject requires {int(rc)} clicks vs {int(ac)} for accept")
        al = b.get("accept_layer")
        rl = b.get("reject_layer")
        if isinstance(al, (int, float)) and isinstance(rl, (int, float)) and rl > al:
            issues.append(f"reject buried on layer {int(rl)} vs layer {int(al)} for accept")
        if b.get("accept_prominent") is True and b.get("reject_hidden") is True:
            issues.append("reject option visually hidden")
        if issues:
            add(
                Severity.MEDIUM, "cookies", "privacy-consent-accept-reject-asymmetry",
                "Asymmetric accept/reject consent UI (dark pattern)",
                f"The consent banner makes rejecting harder than accepting: "
                f"{'; '.join(issues)}.",
                evidence=f"phase={ui_cap.phase} {'; '.join(issues)}",
                phase=ui_cap.phase,
            )

    # --- 6. Consent state persistence on revisit ---
    if rev is not None and rej is not None:
        reprompted = rev.banner.get("shown") is True
        reverted = any(
            str(rev.consent_state.get(k, "")).lower() == "granted"
            for k in _CONSENT_DENY_FIELDS
        )
        new_trackers = sorted(rev.tracker_requests)
        if reprompted or reverted or new_trackers:
            reasons = []
            if reprompted:
                reasons.append("banner re-shown after reject")
            if reverted:
                reasons.append("consent state reverted to granted")
            if new_trackers:
                reasons.append(f"trackers fired on revisit ({', '.join(new_trackers[:5])})")
            add(
                Severity.MEDIUM, "cookies", "privacy-consent-state-not-persisted",
                "Rejected consent choice not persisted on revisit",
                f"On revisit after rejecting consent, the previous choice was "
                f"not respected: {'; '.join(reasons)}.",
                evidence=f"phase=revisit {'; '.join(reasons)}",
                phase="revisit",
                domains=new_trackers[:20],
            )

    # --- 7. Partial / customized consent check ---
    if cus is not None and cus.denied_categories:
        denied = cus.denied_categories
        ad_denied = bool(denied & {"advertising", "marketing", "ads", "targeting"})
        analytics_denied = bool(denied & {"analytics", "statistics", "performance"})
        violated_hosts: List[str] = []
        violated_cookies: List[str] = []
        for host, info in sorted(cus.tracker_requests.items()):
            cat = info.get("category")
            if (cat == "advertising" and ad_denied) or (cat == "analytics" and analytics_denied):
                violated_hosts.append(host)
        for v in cus.active_cookies.values():
            cat = v.get("category")
            if (cat == "advertising" and ad_denied) or (cat == "analytics" and analytics_denied):
                violated_cookies.append(v["name"])
        if violated_hosts or violated_cookies:
            add(
                Severity.MEDIUM, "cookies", "privacy-consent-partial-ignored",
                "Denied category trackers fired under partial consent",
                f"Under customized consent (denied: {', '.join(sorted(denied))}), "
                f"activity for denied categories was still observed "
                f"(hosts: {', '.join(violated_hosts[:5]) or 'none'}; "
                f"cookies: {', '.join(sorted(violated_cookies)[:5]) or 'none'}).",
                evidence=(
                    f"phase=post_customize denied={','.join(sorted(denied))} "
                    f"hosts={','.join(violated_hosts[:5])}"
                ),
                phase="post_customize",
                denied_categories=sorted(denied),
                domains=violated_hosts[:20],
                cookies=sorted(violated_cookies)[:20],
            )

    # --- 8. Event timeline ordering check ---
    for cap in phases.values():
        if not cap.events:
            continue
        decision_ts: Optional[float] = None
        decision_type = ""
        for ev in cap.events:
            if ev["type"] in ("user_accept", "accept", "user_reject", "reject", "consent_decision"):
                if ev["ts"] is not None:
                    decision_ts = ev["ts"] if decision_ts is None else min(decision_ts, ev["ts"])
                    decision_type = ev["type"]
        if decision_ts is not None:
            early_events = [
                ev["type"] for ev in cap.events
                if ev["ts"] is not None and ev["ts"] < decision_ts and (
                    ev["type"] in ("tracker_request", "tracking_cookie", "pixel_fired")
                    or (ev["type"] == "consent_update" and ev["state"] == "granted")
                )
            ]
            has_update_after = any(
                ev["type"] == "consent_update" and (ev["ts"] is None or ev["ts"] >= decision_ts)
                for ev in cap.events
            )
            if early_events:
                add(
                    Severity.MEDIUM, "cookies", "privacy-consent-event-before-decision",
                    "Tracking or consent grant occurred before user decision",
                    f"In the {cap.phase} event timeline, event(s) "
                    f"({', '.join(sorted(set(early_events)))}) fired before "
                    f"{decision_type} (ts={decision_ts}).",
                    evidence=f"phase={cap.phase} early={','.join(sorted(set(early_events)))} before {decision_type}",
                    phase=cap.phase,
                    early_events=sorted(set(early_events)),
                )
                break
            if not has_update_after:
                add(
                    Severity.MEDIUM, "cookies", "privacy-consent-event-before-decision",
                    "Consent decision did not emit a consent update event",
                    f"In the {cap.phase} event timeline, {decision_type} was "
                    "recorded without any subsequent consent_update event.",
                    evidence=f"phase={cap.phase} decision={decision_type} missing consent_update",
                    phase=cap.phase,
                    missing_update=True,
                )
                break

    summary = _build_summary(
        phases, continuing_trackers, continuing_cookies,
        continuing_storage, gpc_ignored=gpc_ignored,
    )
    return p._dedupe(findings)[:MAX_FINDINGS], summary


def _build_summary(phases: Dict[str, _PhaseCapture],
                   continuing_trackers: List[str],
                   continuing_cookies: List[str],
                   continuing_storage: List[str],
                   *,
                   gpc_ignored: bool) -> Dict[str, Any]:
    pre = phases.get("pre_consent")
    rej = phases.get("post_reject")
    acc = phases.get("post_accept")
    return {
        "phases_observed": sorted(phases),
        "pre_consent_trackers": len(pre.tracker_requests) if pre else 0,
        "pre_consent_cookies": len(pre.active_cookies) if pre else 0,
        "pre_consent_storage_keys": len(pre.storage_keys) if pre else 0,
        "pre_consent_pii_hosts": len(pre.pii_egress) if pre else 0,
        "post_reject_continuing_trackers": len(continuing_trackers),
        "post_reject_continuing_cookies": len(continuing_cookies),
        "post_reject_continuing_storage": len(continuing_storage),
        "post_accept_trackers": len(acc.tracker_requests) if acc else 0,
        "post_reject_requests": rej.raw_requests if rej else 0,
        "cookieless_pings_suppressed": sum(c.cookieless_pings for c in phases.values()),
        "gpc_ignored": bool(gpc_ignored),
    }


def analyze_pre_consent_differential(data: Any, *, source: str = "provided") -> List[Finding]:
    """Compare pre-consent and post-reject captures (offline, redacted)."""
    phases, _site = _extract_phases(data)
    findings, _summary = _evaluate_phases(phases, source=source, differential_only=True)
    return findings


def analyze_consent_flow(data: Any, *, source: str = "provided") -> List[Finding]:
    """Run full pre-consent differential and consent-flow analysis."""
    phases, _site = _extract_phases(data)
    findings, _summary = _evaluate_phases(phases, source=source, differential_only=False)
    return findings


def analyze_consent_flow_with_summary(
    data: Any, *, source: str = "provided"
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Return ``(findings, consent_flow_summary)`` for orchestrator wiring."""
    phases, _site = _extract_phases(data)
    return _evaluate_phases(phases, source=source, differential_only=False)


def analyze_consent_flow_from_files(
    named_docs: Sequence[Tuple[str, str]],
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Assemble multi-file captures (e.g. pre_consent.har.json + post_reject.har.json)."""
    p = _priv()
    all_findings: List[Finding] = []
    combined_phases: Dict[str, _PhaseCapture] = {}
    site_domain = ""

    # First pass: inspect single files that are already multi-state bundles.
    parsed_files: List[Tuple[str, dict]] = []
    for name, text in named_docs:
        stripped = (text or "").strip()
        if not stripped.startswith("{"):
            continue
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            continue
        if isinstance(doc, dict):
            parsed_files.append((name, doc))
            site_domain = site_domain or _extract_site_domain(doc)

    saw_standalone_phase = False
    for name, doc in parsed_files:
        phases, _sd = _extract_phases(doc)
        if phases:
            f_list, _sum = _evaluate_phases(phases, source=name, differential_only=False)
            all_findings.extend(f_list)
            for pk, pv in phases.items():
                combined_phases.setdefault(pk, pv)
            continue
        pname = _canonical_phase(name)
        if pname and pname not in combined_phases:
            cap = _parse_phase_capture(pname, doc, site_domain)
            if cap is not None:
                combined_phases[pname] = cap
                saw_standalone_phase = True

    summary: Dict[str, Any] = {}
    if combined_phases:
        comb_findings, summary = _evaluate_phases(
            combined_phases, source="captures", differential_only=False
        )
        if saw_standalone_phase:
            all_findings.extend(comb_findings)

    return p._dedupe(all_findings)[:MAX_FINDINGS], summary
