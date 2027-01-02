"""Wave57 lane A: universal negative control in the truth kernel.

VERIFIED (proof-gated) requires a negative control that stayed silent.
Missing, inconclusive, or fired controls downgrade to POSSIBLE -- generically,
whatever scanner/validator produced the finding, through the same receipt
gate every VERIFIED claim already passes (engine, report, renderers,
templates, retest).
"""
from app.models import Finding, Severity
from app.validation.negative_control import (
    attach_negative_control,
    evaluate_negative_control,
    fired_control,
    silent_control,
)
from app.validation.receipt import enforce_receipt_gate, verify_receipt_evidence

QUOTE = "root:x:0:0:root:/root:/bin/bash"
BODY = f"prefix {QUOTE} suffix"


def _finding(nc_marker="absent", *, category="vulns", tier="",
             extra_meta=None, proof_extra=None):
    proof = {
        "validator": "any_scanner",
        "request": {"method": "GET", "url": "http://lab.test/x"},
        "response": {"status": 200, "body_snippet": BODY},
        "observed_delta": "probe produced the signal",
        "evidence_quote": QUOTE,
        "captured_response": {"body": BODY},
    }
    if proof_extra:
        proof.update(proof_extra)
    meta = {"proof": proof, "proof_attached": True}
    if nc_marker != "absent":
        meta["negative_control"] = nc_marker
    if extra_meta:
        meta.update(extra_meta)
    return Finding(
        severity=Severity.HIGH, category=category, title="t",
        description="d", evidence=QUOTE, url="http://lab.test/x",
        confidence="VERIFIED", tier=tier, metadata=meta)


# -- missing / fired / inconclusive downgrade --------------------------------

def test_verified_without_negative_control_downgrades():
    f = _finding()
    ok, reason = verify_receipt_evidence(f)
    assert (ok, reason) == (False, "missing_negative_control")
    eff, reason, _ = enforce_receipt_gate(f, mutate=True)
    assert (eff, reason) == ("POSSIBLE", "missing_negative_control")
    assert f.confidence == "POSSIBLE"
    assert f.metadata["downgrade_reason"] == "missing_negative_control"
    assert f.metadata["negative_control_status"] == "missing"


def test_fired_negative_control_downgrades_despite_verbatim_quote():
    f = _finding({"kind": "benign_value", "signal_present": True,
                  "status": "fired"})
    eff, reason, _ = enforce_receipt_gate(f, mutate=True)
    assert (eff, reason) == ("POSSIBLE", "negative_control_fired")
    assert f.metadata["negative_control_status"] == "fired"


def test_inconclusive_or_unconfigured_control_downgrades():
    for nc in ({"status": "inconclusive"}, {"status": "error"},
               {"status": "not_configured"}, {"status": "skipped"},
               {}, None, False, "none"):
        f = _finding(nc)
        ok, reason = verify_receipt_evidence(f)
        assert not ok, nc
        assert reason in ("missing_negative_control",
                          "negative_control_inconclusive"), (nc, reason)


def test_silent_negative_control_keeps_verified():
    f = _finding(silent_control("benign_value", status_code=200))
    eff, reason, receipt = enforce_receipt_gate(f, mutate=True)
    assert (eff, reason) == ("VERIFIED", None)
    assert receipt is True
    assert f.metadata["negative_control_status"] == "silent"
    status, _reason, record = evaluate_negative_control(f)
    assert status == "silent"
    assert record["signal_present"] is False


# -- generic across producers: legacy shapes already in the tree ------------

def test_legacy_extra_negative_control_shapes():
    silent = _finding(proof_extra={"extra": {"negative_control": {
        "baseline_has_header": False}}})
    assert verify_receipt_evidence(silent) == (True, None)
    fired = _finding(proof_extra={"extra": {"negative_control": {
        "baseline_contained_product": True}}})
    assert verify_receipt_evidence(fired) == (
        False, "negative_control_fired")
    plural = _finding(extra_meta={"negative_controls": {
        "unauthenticated_status": 401, "signal_present": False}})
    assert verify_receipt_evidence(plural) == (True, None)


def test_template_negative_control_meta_shapes():
    silent = _finding(extra_meta={"negative_control_matched": False,
                                  "negative_control_status": "silent"})
    assert verify_receipt_evidence(silent) == (True, None)
    fired = _finding(extra_meta={"negative_control_matched": True})
    assert verify_receipt_evidence(fired) == (
        False, "negative_control_fired")
    unconfigured = _finding(
        extra_meta={"negative_control_status": "not_configured"})
    ok, reason = verify_receipt_evidence(unconfigured)
    assert not ok and reason == "missing_negative_control"


def test_twin_clean_and_twin_fired():
    refuted = _finding(proof_extra={
        "twin": {"name": "patched", "outcome": "refuted"},
        "controls_satisfied": ["owner-positive", "negative-twin"]})
    assert verify_receipt_evidence(refuted) == (True, None)
    confirmed = _finding(proof_extra={
        "twin": {"name": "patched", "outcome": "confirmed"}})
    assert verify_receipt_evidence(confirmed) == (
        False, "negative_control_fired")
    inconclusive = _finding(proof_extra={
        "twin": {"name": "patched", "outcome": "inconclusive"}})
    ok, reason = verify_receipt_evidence(inconclusive)
    assert not ok


def test_baseline_blob_computable_control():
    # Quote absent from the captured baseline/control body: silent, and the
    # kernel can check it itself rather than trusting a claim.
    silent = _finding(proof_extra={
        "baseline_response": {"body": "ordinary page, no signal"}})
    assert verify_receipt_evidence(silent) == (True, None)
    # Quote present in baseline: fired -- even if a silent control is claimed.
    fired = _finding(
        silent_control("benign_value"),
        proof_extra={"baseline_response": {"body": BODY}})
    assert verify_receipt_evidence(fired) == (
        False, "negative_control_fired")


def test_any_category_scanner_finding_gated_the_same():
    for category in ("graphql", "jwt", "bola", "templates", "secrets",
                     "counterfactual", "business"):
        assert verify_receipt_evidence(_finding(category=category))[0] is False
        ok_f = _finding(silent_control("control"), category=category)
        assert verify_receipt_evidence(ok_f) == (True, None)


# -- tiers / non-VERIFIED untouched ------------------------------------------

def test_non_verified_and_non_proof_tiers_untouched():
    f = _finding()
    f.confidence = "LIKELY"
    assert enforce_receipt_gate(f, mutate=True)[0] == "LIKELY"
    for tier in ("simulated", "operator-confirmed", "observed"):
        g = _finding(tier=tier)
        # observed VERIFIED is not a proof-gated claim; gate exempts it
        # exactly as the receipt gate already did.
        assert verify_receipt_evidence(g) == (True, None), tier


# -- producer helpers ---------------------------------------------------------

def test_attach_helper_and_package_proof():
    f = _finding()
    attach_negative_control(f, silent_control("random_path",
                                              status_code=404))
    assert verify_receipt_evidence(f) == (True, None)
    assert f.metadata["proof"]["negative_control"]["status"] == "silent"

    from app.validation.base import BaseValidator

    class _V(BaseValidator):
        name = "unit"

        def can_validate(self, finding):
            return True

        def validate(self, finding):
            return finding

    v = _V()
    g = _finding()
    g.confidence = "POSSIBLE"
    v.package_proof(g, {"method": "GET", "url": "http://lab.test/x"},
                    {"status": 200, "body_snippet": BODY},
                    "delta", evidence_quote=QUOTE,
                    negative_control=silent_control("benign_value"))
    assert g.confidence == "VERIFIED"
    assert g.metadata["proof"]["negative_control"]["status"] == "silent"

    h = _finding()
    h.confidence = "POSSIBLE"
    v.package_proof(h, {"method": "GET", "url": "http://lab.test/x"},
                    {"status": 200, "body_snippet": BODY},
                    "delta", evidence_quote=QUOTE)
    assert h.confidence == "POSSIBLE"  # no control -> cannot verify
    assert h.metadata["downgrade_reason"] == "missing_negative_control"

    i = _finding()
    i.confidence = "POSSIBLE"
    v.package_proof(i, {"method": "GET", "url": "http://lab.test/x"},
                    {"status": 200, "body_snippet": BODY},
                    "delta", evidence_quote=QUOTE,
                    negative_control=fired_control("benign_value"))
    assert i.confidence == "POSSIBLE"
    assert i.metadata["downgrade_reason"] == "negative_control_fired"


def test_report_effective_confidence_applies_control_gate():
    from app.report import _effective_confidence
    assert _effective_confidence(_finding())[0] == "POSSIBLE"
    assert _effective_confidence(
        _finding(silent_control("c")))[0] == "VERIFIED"
    assert _effective_confidence(
        _finding(fired_control("c")))[0] == "POSSIBLE"


def test_assignment_controls_dict_and_positive_probe_success():
    from app.assignment_proof import build_proof
    proof = build_proof(
        method="POST", url="http://lab.test/x", page_url="http://lab.test/",
        payload="p", status=200, body=BODY, evidence_quote=QUOTE,
        delta="d", controls={"garbage_status": 200,
                             "garbage_success": False,
                             "trigger_success": True})
    assert proof["negative_control"]["status"] == "silent"
    f = _finding(proof_extra={"controls": proof["controls"],
                              "negative_control":
                              proof["negative_control"]})
    assert verify_receipt_evidence(f) == (True, None)
    fired = build_proof(
        method="POST", url="http://lab.test/x", page_url="http://lab.test/",
        payload="p", status=200, body=BODY, evidence_quote=QUOTE,
        delta="d", controls={"false_success": True})
    assert fired["negative_control"]["status"] == "fired"
    empty = build_proof(
        method="POST", url="http://lab.test/x", page_url="http://lab.test/",
        payload="p", status=200, body=BODY, evidence_quote=QUOTE,
        delta="d", controls={})
    assert empty["negative_control"]["status"] == "missing"


def test_positive_controls_alone_do_not_satisfy_gate():
    f = _finding(proof_extra={
        "controls_satisfied": ["owner-positive", "stranger-positive"]})
    ok, reason = verify_receipt_evidence(f)
    assert (ok, reason) == (False, "missing_negative_control")
