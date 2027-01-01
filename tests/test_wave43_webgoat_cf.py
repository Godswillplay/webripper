"""Wave 43: seeded lesson search vs server-error (tracker-conflict) twin.

Live diagnosis (fresh WebGoat, 2027-01-01): the first identity to
complete the seeded-profile lesson poisons the assignment tracker
for every later identity -- lesson-login and every profile/{id}
item read (own id included) answer HTTP 500
(DataIntegrityViolation on the lesson-tracker assignment table),
while the own-profile read still returns the seeded id/marker.
Wave 42 burned the full 16-probe neighbour cap on such 500s and
abstained blaming the search cap.  The item route itself is
broken server-side, so no neighbour search can be decisive: the
engine must prove that with the own-id item control *before*
searching and abstain for that proven reason, spending no
neighbour probes.  When the own-id item shell calibrates but
every neighbour answers 5xx, the abstention reason must say so
(server error per neighbour), not "patched indistinguishable".
No false VERIFIED either way; controls stay silent.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from app.counterfactual_auto import run_counterfactual_auto
from tests.test_wave11_counterfactual_lesson import recon, settings
from tests.test_wave12_counterfactual_lesson_session import (
    ADA, SeededLessonAPI, lesson_exp)


class TrackerConflictAPI(SeededLessonAPI):
    """Item route 500s for every id; lesson login 500s yet the
    lesson session is established (own profile readable)."""

    def __call__(self, probe, headers):
        out = super().__call__(probe, headers)
        path = urlparse(probe["url"]).path
        if probe["method"].upper() == "POST" and \
                path.endswith("/AccessLesson/login"):
            return {"status": 500, "body": '{"error":"tracker"}',
                    "headers": {}, "error": ""}
        if re.search(r"/AccessLesson/profile/\d+$", path):
            return {"status": 500, "body": '{"error":"tracker"}',
                    "headers": {}, "error": ""}
        return out


class NeighbourErrorAPI(SeededLessonAPI):
    """Own-id item shell calibrates; every other id 500s."""

    def __call__(self, probe, headers):
        out = super().__call__(probe, headers)
        path = urlparse(probe["url"]).path
        m = re.search(r"/AccessLesson/profile/(\d+)$", path)
        if m and int(m.group(1)) != ADA["userId"]:
            return {"status": 500, "body": '{"error":"boom"}',
                    "headers": {}, "error": ""}
        return out


def test_tracker_conflict_abstains_proven_without_search():
    api = TrackerConflictAPI("seeded-vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=44), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "inconclusive", exp
    assert result["findings"] == []
    seeded = exp["seeded_lesson"]
    assert seeded["lesson_session_manufactured"] is True
    assert seeded["neighbor_probes"] == 0, seeded
    assert seeded["own_item_status"] == 500, seeded
    assert "own-id" in exp["reason"] and "500" in exp["reason"], \
        exp["reason"]
    assert "search cap" not in exp["reason"], exp["reason"]
    # No neighbour item probes were sent at all (own-id diagnostic
    # is the only item-route request).
    item_calls = [c for c in api.calls
                  if re.search(r"/AccessLesson/profile/\d+$", c[1])]
    assert len(item_calls) == 1, api.calls


def test_neighbour_server_errors_abstain_with_proven_reason():
    api = NeighbourErrorAPI("seeded-vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=44), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "inconclusive", exp
    assert result["findings"] == []
    seeded = exp["seeded_lesson"]
    assert seeded["neighbor_probes"] == seeded["neighbor_search_cap"]
    assert seeded["neighbor_server_errors"] == \
        seeded["neighbor_probes"], seeded
    assert "server error" in exp["reason"], exp["reason"]
    assert "patched" not in exp["reason"], exp["reason"]
