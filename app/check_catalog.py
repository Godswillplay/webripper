"""Check-catalog registry: every lane check, enumerable and diffable.

Wave 0 foundation (specialist plan section 7.2).  A check definition is
the stable identity of a detector: id, owning lane, title, typical
severity, the strongest proof tier it may claim (``tier_ceiling`` --
proof is a feature, not a limiter, but a provided-data check must not
claim proof-gated), CWE / benchmark / ATT&CK mapping, remediation, and
the ground-truth case that exercises it.

Seed definitions for existing checks live in
:mod:`app.check_catalog_data` (mechanically harvested from the lane
modules; see that module for method and known gaps).  New lane work
registers its checks here -- in code for now; the registry is plain
data so a later wave can diff versions or expose it over MCP/CLI
without changing callers.  ``format_checks_list`` is the text helper
the CLI wiring will call.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional

from .check_catalog_data import SEED_CHECKS

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
TIER_CEILINGS = ("observed", "simulated", "operator-confirmed",
                 "proof-gated")
# Strength order for tier-ceiling comparisons (weakest claim first).
TIER_RANK = {name: i for i, name in enumerate(TIER_CEILINGS)}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-/]*$")
_LANE_RE = re.compile(r"^[a-z][a-z0-9_]*$")


@dataclass(frozen=True)
class CheckDefinition:
    """One catalogued check. ``severity=""`` means it varies by context."""

    id: str
    lane: str
    title: str
    severity: str = ""
    tier_ceiling: str = "observed"
    cwe: str = ""
    benchmark: str = ""   # e.g. "CIS AWS 1.4", "MASVS-PLATFORM-1"
    attack: str = ""      # MITRE ATT&CK technique id, e.g. "T1078"
    remediation: str = ""
    gt_case: str = ""     # ground-truth case name exercising this check

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _ID_RE.match(self.id):
            raise ValueError(f"invalid check id: {self.id!r}")
        if not isinstance(self.lane, str) or not _LANE_RE.match(self.lane):
            raise ValueError(f"invalid lane: {self.lane!r}")
        if not str(self.title or "").strip():
            raise ValueError(f"check {self.id} needs a title")
        severity = str(self.severity or "").strip().upper()
        if severity and severity not in SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity!r}")
        object.__setattr__(self, "severity", severity)
        tier = str(self.tier_ceiling or "").strip().lower()
        if tier not in TIER_CEILINGS:
            raise ValueError(f"invalid tier ceiling: {self.tier_ceiling!r}")
        object.__setattr__(self, "tier_ceiling", tier)


class CheckCatalog:
    """A registry of check definitions, seeded from existing lanes."""

    def __init__(self, seed: bool = True) -> None:
        self._by_id: Dict[str, CheckDefinition] = {}
        if seed:
            # Benchmark/CWE/ATT&CK mapping (Wave 6): seed CWE wins,
            # missing fields filled by app.benchmark_mapping rules.
            from .benchmark_mapping import enrich
            for cid, lane, title, severity, cwe, remediation in SEED_CHECKS:
                mapping = enrich(cid, lane, title, seed_cwe=cwe)
                self.register(CheckDefinition(
                    id=cid, lane=lane, title=title, severity=severity,
                    cwe=mapping["cwe"], benchmark=mapping["benchmark"],
                    attack=mapping["attack"], remediation=remediation))
            # Flagship counterfactual lane: canary proofs may claim
            # proof-gated; the no-canary shape leak is capped observed.
            for cid, title, severity, tier, gt in (
                ("counterfactual.stranger_private_canary_leak",
                 "Private canary object readable by stranger identity "
                 "(twin-calibrated counterfactual proof)",
                 "HIGH", "proof-gated", "counterfactual-vulnerable-twin"),
                ("counterfactual.anonymous_private_canary_leak",
                 "Private canary object readable anonymously "
                 "(twin-calibrated counterfactual proof)",
                 "CRITICAL", "proof-gated", "counterfactual-anon-twin"),
                ("counterfactual.private_shape_leak",
                 "Private object shape readable by unauthorized identity "
                 "(no canary; likelihood only)",
                 "HIGH", "observed", "counterfactual-shape-leak"),
                ("counterfactual.stranger_private_write_persisted",
                 "Private disposable object writable by stranger "
                 "identity, persistence verified by owner read-back "
                 "and rolled back (multi-operation counterfactual proof)",
                 "CRITICAL", "proof-gated",
                 "counterfactual-write-vulnerable"),
                ("counterfactual.anonymous_private_write_persisted",
                 "Private disposable object writable anonymously, "
                 "persistence verified by owner read-back and rolled "
                 "back (multi-operation counterfactual proof)",
                 "CRITICAL", "proof-gated", "counterfactual-anon-write"),
                ("counterfactual.stranger_private_delete_effective",
                 "Private disposable object deletable by stranger "
                 "identity, effect verified by owner read-back and "
                 "object recreated (multi-operation counterfactual)",
                 "CRITICAL", "proof-gated",
                 "counterfactual-delete-vulnerable"),
                ("counterfactual.anonymous_private_delete_effective",
                 "Private disposable object deletable anonymously, "
                 "effect verified by owner read-back and object "
                 "recreated (multi-operation counterfactual)",
                 "CRITICAL", "proof-gated",
                 "counterfactual-anon-delete"),
                ("counterfactual.deleted_object_still_readable",
                 "Deleted disposable canary object still readable "
                 "(auto-discovered lifecycle replay, pre/post-state)",
                 "HIGH", "proof-gated", "counterfactual-lifecycle"),
                ("counterfactual.multi_resource_container_leak",
                 "Session-owned container readable by unauthorized "
                 "identity (multi-resource counterfactual proof)",
                 "HIGH", "proof-gated", "counterfactual-multi-container"),
                ("counterfactual.multi_resource_child_leak",
                 "Foreign-key child object readable by unauthorized "
                 "identity (multi-resource counterfactual proof)",
                 "HIGH", "proof-gated", "counterfactual-multi-child"),
                ("counterfactual.lesson_profile_leak",
                 "Private lesson profile marker readable by stranger "
                 "identity (twin-calibrated counterfactual proof)",
                 "HIGH", "proof-gated", "counterfactual-lesson-profile"),
                ("counterfactual.lesson_profile_anon_leak",
                 "Private lesson profile marker readable anonymously "
                 "(twin-calibrated counterfactual proof)",
                 "CRITICAL", "proof-gated",
                 "counterfactual-lesson-profile-anon"),
                ("counterfactual.anonymous_create_persisted",
                 "Anonymous create persisted a private canary object on "
                 "an authenticated resource (auto-discovered write "
                 "experiment, read-back verified)",
                 "CRITICAL", "proof-gated", "counterfactual-anon-create"),
                ("counterfactual.collection_canary_leak",
                 "Private canary object present in unauthorized "
                 "collection listing (auto-discovered invariant)",
                 "HIGH", "proof-gated", "counterfactual-collection"),
            ):
                self.register(CheckDefinition(
                    id=cid, lane="counterfactual", title=title,
                    severity=severity, tier_ceiling=tier, cwe="CWE-639",
                    benchmark="OWASP API1:2023 BOLA", attack="T1078",
                    remediation="Enforce object-level authorization on "
                                "every request against the authenticated "
                                "principal's ownership/sharing.",
                    gt_case=gt))


            # Wave16 active classes (authorized live proofs in the
            # auth_flow / jwt scanners): XXE, NoSQL operator injection,
            # JWT kid/jwk/alg-confusion, 2FA bypass, file upload,
            # coupon/business-logic. Each is differential with
            # negative controls and a hardened-twin fixture case.
            for cid, lane, title, severity, cwe, gt in (
                ("jwt_alg_none_escalated", "identity_sso",
                 "JWT alg=none token with escalated claims accepted",
                 "CRITICAL", "CWE-347", "wave16-jwt-none"),
                ("jwt_alg_none_case_variant", "identity_sso",
                 "JWT alg=None case-variant token accepted",
                 "CRITICAL", "CWE-347", "wave16-jwt-none-case"),
                ("jwt_empty_signature", "identity_sso",
                 "JWT empty signature accepted (stripped)",
                 "CRITICAL", "CWE-347", "wave16-jwt-stripped"),
                ("jwt_kid_dev_null", "identity_sso",
                 "JWT kid path traversal to empty key (/dev/null)",
                 "CRITICAL", "CWE-347", "wave16-jwt-kid-devnull"),
                ("jwt_kid_sqli", "identity_sso",
                 "JWT kid SQL injection (UNION SELECT key)",
                 "CRITICAL", "CWE-347", "wave16-jwt-kid-sqli"),
                ("jwt_embedded_jwk", "identity_sso",
                 "JWT embedded jwk self-signed token accepted",
                 "CRITICAL", "CWE-347", "wave16-jwt-jwk"),
                ("jwt_alg_confusion_public_key", "identity_sso",
                 "JWT RS->HS algorithm confusion (public key as HMAC)",
                 "CRITICAL", "CWE-347", "wave16-jwt-confusion"),
                ("two_factor_bypass", "identity_sso",
                 "Two-factor authentication bypass (not enforced / "
                 "empty or wrong code accepted)",
                 "CRITICAL", "CWE-308", "wave16-2fa"),
                ("nosql_operator_filter", "api_security",
                 "NoSQL operator injection in collection filter",
                 "HIGH", "CWE-943", "wave16-nosql-filter"),
                ("nosql_operator_mass_update", "api_security",
                 "NoSQL operator-id mass update of collection entries",
                 "HIGH", "CWE-943", "wave16-nosql-mass-update"),
                ("nosql_login_bypass", "api_security",
                 "NoSQL operator-object login bypass",
                 "CRITICAL", "CWE-943", "wave16-nosql-login"),
                ("xxe_content_type_switch", "api_security",
                 "XXE via XML content-type switch on JSON endpoint",
                 "HIGH", "CWE-611", "wave16-xxe-content-type"),
                ("xxe_xml_upload", "api_security",
                 "XXE via XML file upload",
                 "HIGH", "CWE-611", "wave16-xxe-upload"),
                ("upload_unrestricted_type", "api_security",
                 "Unrestricted file upload type (HTML canary retrievable)",
                 "HIGH", "CWE-434", "wave16-upload-type"),
                ("upload_size_unenforced", "api_security",
                 "File upload size limit not enforced at 200KB",
                 "MEDIUM", "CWE-400", "wave16-upload-size"),
                ("coupon_forgery", "api_security",
                 "Coupon forgery from expired/observed code transform",
                 "HIGH", "CWE-472", "wave16-coupon-forgery"),
                ("coupon_stacking", "api_security",
                 "Coupon stacking (same code applied twice)",
                 "HIGH", "CWE-472", "wave16-coupon-stacking"),
                ("coupon_reuse_across_accounts", "api_security",
                 "Coupon reuse across accounts",
                 "HIGH", "CWE-472", "wave16-coupon-reuse"),
                ("coupon_discount_tampering", "api_security",
                 "Coupon discount tampering (client-supplied amount)",
                 "HIGH", "CWE-472", "wave16-coupon-tamper"),
                # Wave17 live-shape conversions: kid null/empty,
                # 2FA tmpToken/TOTP replay, unthrottled 2FA verify.
                ("jwt_kid_null", "identity_sso",
                 "JWT kid null/empty (empty-key HMAC) accepted",
                 "CRITICAL", "CWE-347", "wave17-jwt-kid-null"),
                ("two_factor_replay", "identity_sso",
                 "Two-factor verify replay (tmpToken + code reusable)",
                 "HIGH", "CWE-308", "wave17-2fa-replay"),
                ("two_factor_rate_limit_absent", "identity_sso",
                 "Two-factor verify not rate-limited (wrong-code burst)",
                 "MEDIUM", "CWE-308", "wave17-2fa-rate"),
                # Wave21 stateful cart differential (authorized +
                # disposable session, own item, persistence read-back,
                # fake-item + valid-quantity controls, restore/delete,
                # never checkout; twin-fixture gated).
                ("cart_quantity_persisted", "api_security",
                 "Negative/zero/fractional/huge cart quantity persisted "
                 "on own item via update/PATCH/string/add path "
                 "(stateful differential)",
                 "HIGH", "CWE-20", "wave21-cart-quantity"),
                ("cart_price_field_persisted", "api_security",
                 "Client-supplied cart price/total field persisted on "
                 "own item, read back via nested price/basket total "
                 "(stateful differential)",
                 "HIGH", "CWE-472", "wave21-cart-price"),
            ):
                self.register(CheckDefinition(
                    id=cid, lane=lane, title=title, severity=severity,
                    tier_ceiling="proof-gated", cwe=cwe,
                    benchmark="OWASP API Security Top 10",
                    attack="T1190",
                    remediation="See the finding remediation for this "
                                "check; validate server-side with "
                                "negative controls.",
                    gt_case=gt))

    def register(self, definition: CheckDefinition,
                 replace: bool = False) -> CheckDefinition:
        if definition.id in self._by_id and not replace:
            raise ValueError(f"duplicate check id: {definition.id}")
        self._by_id[definition.id] = definition
        return definition

    def get(self, check_id: str) -> Optional[CheckDefinition]:
        return self._by_id.get(str(check_id or "").strip())

    def list_checks(self, lane: Optional[str] = None
                    ) -> List[CheckDefinition]:
        checks = [c for c in self._by_id.values()
                  if lane is None or c.lane == lane]
        return sorted(checks, key=lambda c: (c.lane, c.id))

    def lanes(self) -> List[str]:
        return sorted({c.lane for c in self._by_id.values()})

    def catalog_coverage(self, findings_or_ids: Iterable[Any]
                         ) -> Dict[str, Any]:
        """Which catalogued checks appear in ``findings_or_ids``.

        Items may be check-id strings, finding objects (id read from
        ``metadata`` check_id/kind/crypto_kind or a kind/check_id
        attribute), or dicts with those keys.  Coverage is check-level
        accounting: covered/total overall and per lane, plus the ids
        seen that the catalog does not know (drift signal).
        """
        seen = set()
        for item in findings_or_ids or []:
            cid = _extract_check_id(item)
            if cid:
                seen.add(cid)
        by_lane: Dict[str, Dict[str, Any]] = {}
        for lane in self.lanes():
            lane_checks = self.list_checks(lane=lane)
            covered = [c.id for c in lane_checks if c.id in seen]
            by_lane[lane] = {
                "total": len(lane_checks),
                "covered": len(covered),
                "rate": (len(covered) / len(lane_checks)
                         if lane_checks else 1.0),
                "missing": [c.id for c in lane_checks if c.id not in seen],
            }
        total = len(self._by_id)
        covered_total = sum(v["covered"] for v in by_lane.values())
        return {
            "total": total,
            "covered": covered_total,
            "rate": covered_total / total if total else 1.0,
            "by_lane": by_lane,
            "unknown_ids": sorted(seen - set(self._by_id)),
        }


def _extract_check_id(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        for key in ("check_id", "kind", "crypto_kind"):
            if item.get(key):
                return str(item[key]).strip()
        meta = item.get("metadata")
        if isinstance(meta, dict):
            return _extract_check_id(meta)
        return ""
    meta = getattr(item, "metadata", None)
    if isinstance(meta, dict):
        found = _extract_check_id(meta)
        if found:
            return found
    for attr in ("check_id", "kind"):
        value = getattr(item, attr, "")
        if value:
            return str(value).strip()
    return ""


_DEFAULT = CheckCatalog()


def register(definition: CheckDefinition,
             replace: bool = False) -> CheckDefinition:
    return _DEFAULT.register(definition, replace=replace)


def get(check_id: str) -> Optional[CheckDefinition]:
    return _DEFAULT.get(check_id)


def list_checks(lane: Optional[str] = None) -> List[CheckDefinition]:
    return _DEFAULT.list_checks(lane=lane)


def catalog_coverage(findings_or_ids: Iterable[Any]) -> Dict[str, Any]:
    return _DEFAULT.catalog_coverage(findings_or_ids)


def format_checks_list(lane: Optional[str] = None) -> str:
    """Plain-text check list for CLI display (parent wires the flag)."""
    checks = list_checks(lane=lane)
    scope = lane or "all lanes"
    if not checks:
        return f"no checks catalogued for {scope}"
    lines = [f"{len(checks)} checks ({scope})"]
    current = None
    for check in checks:
        if lane is None and check.lane != current:
            current = check.lane
            lines.append(f"[{current}]")
        severity = check.severity or "-"
        mapping = "; ".join(p for p in (check.cwe, check.benchmark,
                                        check.attack) if p)
        suffix = f" [{mapping}]" if mapping else ""
        lines.append(f"  {check.id:<48} {severity:<8} {check.title}{suffix}")
    return "\n".join(lines)
