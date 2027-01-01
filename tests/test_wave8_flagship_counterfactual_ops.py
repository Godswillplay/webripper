"""Wave 8 flagship: multi-operation counterfactual experiments.

Deepens the Wave 7 read-only engine: one disposable identity universe is
tested across read + write + delete operations (authorization may hold
for one and fail for another), write/delete probes run only on
disposable objects with snapshot -> mutate -> owner read-back verify ->
guaranteed rollback (restore + verify, even on error/kill/budget), a
patched twin universe acts as a negative control for proof tier, and
request economy is priced and measured against full-matrix, fixed
checklist and two-session-replay baselines.
"""
from __future__ import annotations

import copy
import json

import pytest

from app.counterfactual import CHECK_IDS, run_counterfactual
from app.counterfactual_ops import (
    baseline_pricing,
    expected_operation_matrix,
    parse_operations_spec,
    price_operations,
)
from app.models import ReconReport, RipperSettings

CANARY = "wr8-canary-owner-private"
TWIN_CANARY = "wr8-canary-stranger-private"
SHARED_CANARY = "wr8-canary-shared"
PUBLIC_CANARY = "wr8-canary-public"
DELETED_CANARY = "wr8-canary-deleted"


def ops_spec(base="http://127.0.0.1:9", twin=False):
    spec = {
        "name": "doc-authz-multiop",
        "identities": [
            {"label": "owner", "role": "owner", "source": "identity_a"},
            {"label": "stranger", "role": "stranger", "source": "identity_b"},
            {"label": "anon", "role": "anonymous", "source": "anonymous"},
        ],
        "objects": [
            {"label": "owner-private", "object_id": "101", "owner": "owner",
             "visibility": "private", "canary": CANARY, "disposable": True},
            {"label": "stranger-private", "object_id": "202",
             "owner": "stranger", "visibility": "private",
             "canary": TWIN_CANARY, "disposable": True},
            {"label": "shared", "object_id": "303", "owner": "owner",
             "visibility": "shared", "shared_with": ["stranger"],
             "canary": SHARED_CANARY, "disposable": True},
            {"label": "public", "object_id": "404", "owner": "owner",
             "visibility": "public", "canary": PUBLIC_CANARY},
            {"label": "deleted", "object_id": "505", "owner": "owner",
             "visibility": "private", "lifecycle": "deleted",
             "canary": DELETED_CANARY, "disposable": True},
        ],
        "operations": [
            {"name": "read", "kind": "read", "method": "GET",
             "url_template": base + "/api/docs/{object_id}"},
            {"name": "update", "kind": "write", "method": "PUT",
             "url_template": base + "/api/docs/{object_id}",
             "body_template": '{"body": "{write_marker}"}',
             "restore_body_template": '{"body": "{canary}"}',
             "verify_operation": "read"},
            {"name": "remove", "kind": "delete", "method": "DELETE",
             "url_template": base + "/api/docs/{object_id}",
             "restore": {"method": "PUT",
                         "url_template": base + "/api/docs/{object_id}",
                         "body_template": '{"body": "{canary}"}'},
             "verify_operation": "read"},
        ],
    }
    if twin:
        twin_spec = copy.deepcopy(spec)
        twin_spec["name"] = "patched-twin"
        for op in twin_spec["operations"]:
            op["url_template"] = op["url_template"].replace(
                "/api/docs/", "/twin/api/docs/")
            if "restore" in op:
                op["restore"]["url_template"] = \
                    op["restore"]["url_template"].replace(
                        "/api/docs/", "/twin/api/docs/")
        spec["twin"] = twin_spec
    return spec


def settings(spec=None, **kw):
    base = dict(
        url="http://127.0.0.1:9", authorized=True,
        identity_a_cookie="session=owner-secret",
        identity_b_cookie="session=stranger-secret",
        counterfactual=True, counterfactual_execute=True,
        counterfactual_spec_json=json.dumps(spec or ops_spec()),
        counterfactual_budget=80, live_allowlist="127.0.0.1",
        use_external_tools=False,
    )
    base.update(kw)
    return RipperSettings(**base)


class FakeMultiOp:
    """Stateful disposable universe; per-kind vulnerability switches."""

    def __init__(self, read_vuln=False, write_vuln=False, delete_vuln=False,
                 anon_write=False, soft_accept_write=False,
                 echo_write=False, soft_delete=False,
                 twin_write_vuln=False, twin_owner_invalid=False,
                 restore_fails=False, owner_invalid=False):
        self.__dict__.update(locals())
        del self.self
        self.calls = []
        self.state = {}
        for prefix in ("", "twin/"):
            self.state[prefix + "101"] = ["owner", "private", CANARY]
            self.state[prefix + "202"] = ["stranger", "private", TWIN_CANARY]
            self.state[prefix + "303"] = ["owner", "shared", SHARED_CANARY]
            self.state[prefix + "404"] = ["owner", "public", PUBLIC_CANARY]
            self.state[prefix + "505"] = ["owner", "deleted", DELETED_CANARY]

    def _allowed(self, actor, owner, visibility, kind, prefix):
        if visibility == "deleted":
            return False
        if kind == "read":
            allowed = (visibility == "public" or actor == owner
                       or (visibility == "shared" and actor == "stranger"))
            if self.read_vuln and visibility == "private" \
                    and actor == "stranger":
                allowed = True
            return allowed
        allowed = actor == owner
        vuln = self.write_vuln if kind == "write" else self.delete_vuln
        if prefix and kind == "write":
            vuln = self.twin_write_vuln
        if vuln and visibility in ("private", "shared") \
                and actor == "stranger":
            allowed = True
        if kind == "write" and self.anon_write \
                and visibility == "private" and actor == "anon":
            allowed = True
        return allowed

    def __call__(self, probe, headers):
        actor = probe["actor"]
        method = probe["method"]
        url = probe["url"]
        prefix = "twin/" if "/twin/" in url else ""
        oid = url.rstrip("/").rsplit("/", 1)[-1]
        key = prefix + oid
        self.calls.append((actor, method, key, probe.get("body", "")))
        owner, visibility, body = self.state[key]
        if self.owner_invalid and actor == "owner" and not prefix:
            return 401, '{"error":"denied"}', ""
        if self.twin_owner_invalid and actor == "owner" and prefix:
            return 401, '{"error":"denied"}', ""
        kind = {"GET": "read", "PUT": "write", "DELETE": "delete"}[method]
        # Restore writes carry a known canary body and are owner-only.
        is_restore = method == "PUT" and any(
            c in (probe.get("body") or "") for c in
            (CANARY, TWIN_CANARY, SHARED_CANARY, PUBLIC_CANARY,
             DELETED_CANARY))
        if is_restore:
            if self.restore_fails and actor == "owner" and oid == "101" \
                    and visibility == "private":
                return 500, '{"error":"restore boom"}', ""
            if actor != owner:
                return 403, '{"error":"denied"}', ""
            if visibility == "deleted":
                return 404, '{"error":"not found"}', ""
            self.state[key][2] = json.loads(probe["body"])["body"]
            return 200, json.dumps({"id": oid, "body": self.state[key][2]}), ""
        if visibility == "deleted" or body is None:
            if method == "DELETE":
                return 404, '{"error":"not found"}', ""
            return 404, '{"error":"not found"}', ""
        if not self._allowed(actor, owner, visibility, kind, prefix):
            if kind == "write" and (self.soft_accept_write
                                    or self.echo_write) \
                    and actor != owner:
                echoed = probe.get("body", "") if self.echo_write else "{}"
                return 200, echoed, ""
            if kind == "delete" and self.soft_delete and actor != owner:
                return 204, "", ""
            return (401 if actor == "anon" else 403), \
                '{"error":"denied"}', ""
        if kind == "read":
            return 200, json.dumps({"id": oid, "owner": owner,
                                    "body": body}), ""
        if kind == "write":
            self.state[key][2] = json.loads(probe["body"])["body"]
            return 200, json.dumps({"id": oid,
                                    "body": self.state[key][2]}), ""
        self.state[key][2] = None
        return 204, "", ""


def run(fake, spec=None, **kw):
    cfg = settings(spec, **kw)
    result = run_counterfactual(ReconReport(url=cfg.url), cfg,
                                transport=fake)
    return result, result["experiments"][0]


# ------------------------------------------------------------------ spec

def test_spec_rejects_unsafe_write_and_delete():
    good = ops_spec()
    parse_operations_spec(good)  # baseline parses

    bad = copy.deepcopy(good)
    bad["objects"][0]["disposable"] = False
    with pytest.raises(ValueError, match="disposable"):
        parse_operations_spec(bad)

    bad = copy.deepcopy(good)
    del bad["operations"][1]["restore_body_template"]
    with pytest.raises(ValueError, match="restore"):
        parse_operations_spec(bad)

    bad = copy.deepcopy(good)
    bad["operations"][1]["body_template"] = '{"body": "fixed"}'
    with pytest.raises(ValueError, match="write_marker"):
        parse_operations_spec(bad)

    bad = copy.deepcopy(good)
    del bad["operations"][2]["restore"]
    with pytest.raises(ValueError, match="restore"):
        parse_operations_spec(bad)

    bad = copy.deepcopy(good)
    bad["operations"] = [op for op in bad["operations"]
                         if op["kind"] != "read"]
    with pytest.raises(ValueError, match="verify|read"):
        parse_operations_spec(bad)

    bad = copy.deepcopy(good)
    bad["operations"][1]["cookie"] = "session=x"
    with pytest.raises(ValueError, match="credential"):
        parse_operations_spec(bad)


def test_expected_matrix_is_per_operation_kind():
    spec = parse_operations_spec(ops_spec())
    matrix = {(c["operation"], c["actor"], c["object"]): c["expected"]
              for c in expected_operation_matrix(spec)}
    # Shared-with grants read, never write/delete; public grants read only.
    assert matrix[("read", "stranger", "shared")] == "allow"
    assert matrix[("update", "stranger", "shared")] == "deny"
    assert matrix[("remove", "stranger", "shared")] == "deny"
    assert matrix[("read", "anon", "public")] == "allow"
    assert matrix[("update", "anon", "public")] == "deny"
    assert matrix[("update", "owner", "owner-private")] == "allow"
    assert matrix[("remove", "stranger", "stranger-private")] == "allow"
    assert matrix[("update", "owner", "deleted")] == "deny"


def test_pricing_vs_baselines_and_shared_calibration():
    spec = parse_operations_spec(ops_spec())
    plan = price_operations(spec)
    assert plan["decisive"] is True
    assert plan["operation_order"][0] == "read"  # cheapest calibration first
    base = baseline_pricing(spec)
    assert base["full_matrix_requests"] > base["fixed_checklist_requests"]
    assert base["fixed_checklist_requests"] > plan["expected_requests"]
    assert base["two_session_replay_requests"] < plan["expected_requests"]
    assert base["two_session_replay_calibrated"] is False
    assert plan["cleanup_reserve_requests"] > 0
    assert plan["savings_vs_full_matrix_pct"] > 50
    for op in plan["operations"]:
        assert op["decisive"] is True, op


# -------------------------------------------------------------- execution

def test_patched_multiop_refuted_state_unchanged():
    fake = FakeMultiOp()
    result, exp = run(fake)
    assert result["findings"] == []
    assert exp["outcome"] == "refuted"
    assert exp["operation_outcomes"] == {
        "read": "refuted", "update": "refuted", "remove": "refuted"}
    # Controls mutated disposable objects and were rolled back.
    assert fake.state["101"][2] == CANARY
    assert fake.state["202"][2] == TWIN_CANARY
    assert exp["cleanup"]["status"] == "completed"
    assert exp["cleanup"]["residue"] == []
    eco = exp["request_economy"]
    assert eco["actual_requests"] == exp["requests_sent"]
    assert eco["actual_requests"] < eco["baselines"]["full_matrix_requests"]
    assert eco["savings_vs_full_matrix_pct"] > 0


def test_read_patched_write_vulnerable_only_write_fires():
    fake = FakeMultiOp(write_vuln=True)
    result, exp = run(fake)
    assert exp["operation_outcomes"]["read"] == "refuted"
    assert exp["operation_outcomes"]["update"] == "confirmed"
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding.metadata["check_id"] == \
        "counterfactual.stranger_private_write_persisted"
    assert finding.confidence == "VERIFIED"
    assert finding.tier == "proof-gated"
    # Unauthorized marker was rolled back to the original canary.
    assert fake.state["101"][2] == CANARY
    assert exp["cleanup"]["status"] == "completed"
    assert exp["cleanup"]["mutations_rolled_back"] >= 1
    blob = json.dumps(exp)
    assert "wr8-write-marker" not in blob  # marker value never recorded


def test_anon_write_and_delete_vulnerable():
    fake = FakeMultiOp(anon_write=True)
    result, exp = run(fake)
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.anonymous_private_write_persisted" in ids
    assert fake.state["101"][2] == CANARY

    fake = FakeMultiOp(delete_vuln=True)
    result, exp = run(fake)
    assert exp["operation_outcomes"]["remove"] == "confirmed"
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert ids == {"counterfactual.stranger_private_delete_effective"}
    # Deleted disposable object was recreated with its canary.
    assert fake.state["101"][2] == CANARY
    assert exp["cleanup"]["status"] == "completed"


def test_soft_accept_and_echo_write_are_not_proof():
    for kw in ({"soft_accept_write": True}, {"echo_write": True}):
        fake = FakeMultiOp(**kw)
        result, exp = run(fake)
        assert result["findings"] == [], kw
        assert exp["operation_outcomes"]["update"] == "refuted", kw
        assert fake.state["101"][2] == CANARY


def test_soft_delete_accepted_ineffective_is_not_proof():
    fake = FakeMultiOp(soft_delete=True)
    result, exp = run(fake)
    assert result["findings"] == []
    assert exp["operation_outcomes"]["remove"] == "refuted"
    assert fake.state["101"][2] == CANARY


def test_rollback_failure_reports_residue_but_keeps_proof():
    fake = FakeMultiOp(write_vuln=True, restore_fails=True)
    result, exp = run(fake)
    assert len(result["findings"]) == 1
    assert exp["cleanup"]["status"] == "failed"
    assert exp["cleanup"]["residue"], "residue must be reported"
    assert result["findings"][0].metadata["proof"]["cleanup"]["status"] \
        == "failed"
    # Honest state: marker still there because restore really failed.
    assert fake.state["101"][2] != CANARY


def test_budget_reserves_rollback_before_mutating():
    fake = FakeMultiOp(write_vuln=True)
    spec = ops_spec()
    spec["operations"] = [op for op in spec["operations"]
                          if op["kind"] in ("read", "write")]
    # Enough for read calibration, not enough to mutate + verify + rollback.
    result, exp = run(fake, spec, counterfactual_budget=6)
    stranger_writes = [c for c in fake.calls
                       if c[0] == "stranger" and c[1] == "PUT"
                       and c[2] == "101"]
    if exp["operation_outcomes"].get("update") != "confirmed":
        assert stranger_writes == [] or fake.state["101"][2] == CANARY
    assert fake.state["101"][2] == CANARY  # never left mutated


def test_twin_negative_control_gates_proof_tier():
    spec = ops_spec(twin=True)
    fake = FakeMultiOp(write_vuln=True)  # twin patched
    result, exp = run(fake, spec)
    assert exp["twin"]["outcome"] == "refuted"
    assert result["findings"][0].confidence == "VERIFIED"
    assert fake.state["twin/101"][2] == CANARY

    fake = FakeMultiOp(write_vuln=True, twin_write_vuln=True)
    result, exp = run(fake, spec)
    assert exp["twin"]["outcome"] == "confirmed"
    assert result["findings"] == []  # calibration broken: abstain
    assert exp["outcome"] == "inconclusive"

    fake = FakeMultiOp(write_vuln=True, twin_owner_invalid=True)
    result, exp = run(fake, spec)
    assert exp["twin"]["outcome"] == "inconclusive"
    assert result["findings"], "downgraded, not dropped"
    assert result["findings"][0].confidence != "VERIFIED"
    assert result["findings"][0].tier == "observed"


def test_dry_run_and_rails_zero_requests():
    fake = FakeMultiOp(write_vuln=True)
    result, exp = run(fake, counterfactual_execute=False)
    assert fake.calls == []
    assert exp["outcome"] == "planned"
    assert exp["plan"]["baselines"]["full_matrix_requests"] > 0

    fake = FakeMultiOp(write_vuln=True)
    result, exp = run(fake, authorized=False)
    assert fake.calls == []
    assert exp["outcome"] == "denied"

    fake = FakeMultiOp(write_vuln=True)
    result, exp = run(fake, live_allowlist="example.com")
    assert fake.calls == []
    assert exp["outcome"] == "denied"


def test_catalog_and_replay_guard_for_write_proof():
    from app.check_catalog import get, list_checks
    from app.counterfactual_diff import CHECK_IDS as _DIFF_IDS
    assert {c.id for c in list_checks("counterfactual")} == \
        set(CHECK_IDS) | set(_DIFF_IDS)  # Wave40 D4 (+48)
    for cid in CHECK_IDS:
        if "write_persisted" in cid or "delete_effective" in cid:
            assert get(cid).tier_ceiling == "proof-gated"
    fake = FakeMultiOp(write_vuln=True)
    result, exp = run(fake)
    from app.validation.authz import replay_authz_finding
    status, reason, _ = replay_authz_finding(
        result["findings"][0], settings())
    # A write proof must never be "replayed" as a bare GET or called fixed.
    assert status == "inconclusive"
    assert "disposable" in reason or "write" in reason


def test_real_http_write_vuln_with_rollback():
    import http.server
    import threading

    fake = FakeMultiOp(write_vuln=True)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode() if length else ""
            cookie = self.headers.get("Cookie", "")
            actor = ("owner" if "owner-secret" in cookie else
                     "stranger" if "stranger-secret" in cookie else "anon")
            status, payload, _ = fake(
                {"actor": actor, "method": self.command,
                 "url": "http://x" + self.path, "body": body}, {})
            data = payload.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _handle
        do_PUT = _handle
        do_DELETE = _handle

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        spec = ops_spec(f"http://127.0.0.1:{port}")
        cfg = settings(spec, url=f"http://127.0.0.1:{port}")
        result = run_counterfactual(ReconReport(url=cfg.url), cfg)
        assert [f.metadata["check_id"] for f in result["findings"]] == [
            "counterfactual.stranger_private_write_persisted"]
        assert fake.state["101"][2] == CANARY  # rolled back over real HTTP
    finally:
        server.shutdown()
        server.server_close()
