"""Repeat-run variance guard: normalization, spreads, hard failures."""

from benchmarks.variance import RunSummary, compare_runs, finding_identity


def _finding(category="xss", title="Reflected XSS", url="http://127.0.0.1:1/a",
             confidence="POSSIBLE"):
    return {"category": category, "title": title, "url": url,
            "confidence": confidence}


def _report(findings, wall=100.0):
    return {
        "finding_count": len(findings),
        "verified_count": sum(
            1 for f in findings if f["confidence"] == "VERIFIED"),
        "elapsed_seconds": wall,
        "findings": findings,
    }


def test_identity_ignores_port_ids_and_canaries():
    a = _finding(title="IDOR on user 12345 object deadbeef42",
                 url="http://127.0.0.1:18463/WebGoat/users/12345")
    b = _finding(title="IDOR on user 987 object 0123abcd99",
                 url="http://127.0.0.1:9999/WebGoat/users/987")
    assert finding_identity(a) == finding_identity(b)


def test_identity_distinguishes_category_title_path():
    base = _finding()
    assert finding_identity(base) != finding_identity(
        _finding(category="sqli"))
    assert finding_identity(base) != finding_identity(
        _finding(title="Stored XSS"))
    assert finding_identity(base) != finding_identity(
        _finding(url="http://127.0.0.1:1/b"))


def test_identical_runs_are_stable():
    findings = [_finding(), _finding(confidence="VERIFIED")]
    result = compare_runs([
        RunSummary("r1", _report(findings, wall=100.0)),
        RunSummary("r2", _report(list(findings), wall=110.0)),
    ])
    assert result["stable"] is True
    assert result["findings_spread"]["range"] == 0
    assert result["unstable_identities"] == []


def test_flaky_verified_trips_guard_even_at_same_count():
    run1 = [_finding(confidence="VERIFIED"),
            _finding(title="Other", confidence="POSSIBLE")]
    run2 = [_finding(confidence="POSSIBLE"),
            _finding(title="Other", confidence="VERIFIED")]
    result = compare_runs([
        RunSummary("r1", _report(run1)),
        RunSummary("r2", _report(run2)),
    ])
    assert result["verified_spread"]["range"] == 0
    assert len(result["unstable_verified_identities"]) == 2
    assert result["stable"] is False


def test_findings_range_beyond_allowance_trips_guard():
    run1 = [_finding(title=f"F{i}") for i in range(100)]
    run2 = [_finding(title=f"F{i}") for i in range(90)]
    result = compare_runs([
        RunSummary("r1", _report(run1)),
        RunSummary("r2", _report(run2)),
    ])
    assert result["stable"] is False
    # Explicit allowance overrides the default.
    relaxed = compare_runs(
        [RunSummary("r1", _report(run1)), RunSummary("r2", _report(run2))],
        max_findings_range=10,
    )
    assert relaxed["stable"] is True


def test_small_possible_churn_within_allowance_is_stable_but_listed():
    run1 = [_finding(title=f"F{i}") for i in range(200)]
    run2 = [_finding(title=f"F{i}") for i in range(199)]
    result = compare_runs([
        RunSummary("r1", _report(run1)),
        RunSummary("r2", _report(run2)),
    ])
    assert result["stable"] is True
    assert len(result["unstable_identities"]) == 1


def test_extreme_wall_ratio_trips_guard():
    findings = [_finding()]
    result = compare_runs([
        RunSummary("r1", _report(findings, wall=100.0)),
        RunSummary("r2", _report(findings, wall=200.0)),
    ])
    assert result["stable"] is False
    assert result["wall_ratio"] == 2.0


def test_ignore_wall_reports_spread_without_tripping():
    findings = [_finding(confidence="VERIFIED")]
    result = compare_runs(
        [RunSummary("r1", _report(findings, wall=60.0)),
         RunSummary("r2", _report(findings, wall=330.0))],
        max_wall_ratio=None,
    )
    assert result["stable"] is True
    assert result["wall_ratio"] == 5.5
