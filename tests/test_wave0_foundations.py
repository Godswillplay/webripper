"""Wave 0 foundations: check catalog, ingest hardening, GT harness traps.

Local fixtures only; everything synthetic and offline.
"""
from __future__ import annotations

import io
import tarfile
import zipfile

import pytest


# ------------------------------------------------------------------ catalog
def test_catalog_seed_covers_harvested_lane_ids():
    from app.check_catalog import catalog_coverage, get, list_checks

    checks = list_checks()
    assert len(checks) >= 700
    lanes = {c.lane for c in checks}
    # Lanes that emit check_id/kind literals are seeded; mobile and
    # network_ad emit none today (documented gap, not invented IDs).
    assert {"cloud", "container_k8s", "crypto_tls", "database",
            "email_security", "web3"} <= lanes
    assert get("aws.iam.wildcard_admin").lane == "cloud"
    assert get("aws.iam.wildcard_admin").severity == "CRITICAL"
    assert get("no.such.check") is None
    cloud = list_checks(lane="cloud")
    assert cloud and all(c.lane == "cloud" for c in cloud)
    assert [c.id for c in cloud] == sorted(c.id for c in cloud)
    cov = catalog_coverage(["aws.iam.wildcard_admin", "bogus-id"])
    assert cov["covered"] == 1
    assert cov["unknown_ids"] == ["bogus-id"]
    assert cov["by_lane"]["cloud"]["covered"] == 1
    assert cov["total"] == len(checks)


def test_catalog_coverage_accepts_findings():
    from app.check_catalog import catalog_coverage
    from app.models import Finding, Severity

    f = Finding(severity=Severity.HIGH, category="cloud", title="t",
                description="d",
                metadata={"check_id": "aws.iam.wildcard_admin"})
    g = Finding(severity=Severity.LOW, category="web3", title="t",
                description="d", metadata={"kind": "web3-reentrancy"})
    cov = catalog_coverage([f, g])
    assert cov["covered"] == 2
    assert cov["by_lane"]["web3"]["covered"] == 1


def test_catalog_duplicate_and_validation():
    from app.check_catalog import CheckCatalog, CheckDefinition

    cat = CheckCatalog(seed=False)
    d = CheckDefinition(id="x.y_check", lane="cloud", title="X check",
                        severity="high", tier_ceiling="observed",
                        cwe="CWE-269")
    assert d.severity == "HIGH"
    cat.register(d)
    with pytest.raises(ValueError):
        cat.register(d)
    cat.register(CheckDefinition(id="x.y_check", lane="cloud",
                                 title="replaced"), replace=True)
    assert cat.get("x.y_check").title == "replaced"
    for bad in ({"id": "Bad ID!", "lane": "cloud", "title": "t"},
                {"id": "", "lane": "cloud", "title": "t"},
                {"id": "ok.id", "lane": "Cloud Lane", "title": "t"},
                {"id": "ok.id", "lane": "cloud", "title": "t",
                 "severity": "SEVERE"},
                {"id": "ok.id", "lane": "cloud", "title": "t",
                 "tier_ceiling": "proven-ish"}):
        with pytest.raises(ValueError):
            CheckDefinition(**bad)


def test_format_checks_list():
    from app.check_catalog import format_checks_list

    text = format_checks_list("cloud")
    assert "aws.iam.wildcard_admin" in text
    assert "cloud" in text.splitlines()[0]
    assert "no checks" in format_checks_list("no_such_lane").lower()


# ------------------------------------------------------------------- ingest
def test_ingest_bounded_file_and_dir(tmp_path):
    from app.ingest import read_dir_bounded, read_file_bounded

    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 10000)
    res = read_file_bounded(big, max_bytes=100)
    assert res.value is None and res.errors and res.truncated

    ok = tmp_path / "ok.txt"
    ok.write_bytes(b"hello")
    res = read_file_bounded(ok, max_bytes=100)
    assert res.value == b"hello" and not res.errors

    missing = read_file_bounded(tmp_path / "nope", max_bytes=100)
    assert missing.value is None and missing.errors

    (tmp_path / "sub").mkdir()
    for i in range(5):
        (tmp_path / "sub" / f"f{i}.txt").write_text("data")
    res = read_dir_bounded(tmp_path / "sub", max_files=3,
                           max_file_bytes=100, max_total_bytes=1000)
    assert len(res.value) == 3 and res.truncated and res.errors


def test_ingest_zip_slip_and_caps(tmp_path):
    from app.ingest import read_archive_members_bounded, safe_extract_archive

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("good.txt", "hello")
        zf.writestr("../evil.txt", "pwn")
        zf.writestr("/abs.txt", "pwn")
        zf.writestr("big.bin", b"y" * 5000)
    data = buf.getvalue()

    res = read_archive_members_bounded(data, max_members=10,
                                       max_member_bytes=100,
                                       max_total_bytes=1000)
    assert res.value == {"good.txt": b"hello"}
    assert len(res.errors) == 3

    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.bin", b"\x00" * 200_000)
    res = read_archive_members_bounded(bomb.getvalue(), max_ratio=10)
    assert res.value == {} and any("ratio" in e for e in res.errors)

    dest = tmp_path / "out"
    res = safe_extract_archive(data, dest, max_members=10,
                               max_member_bytes=100, max_total_bytes=1000)
    assert res.value == ["good.txt"]
    assert (dest / "good.txt").read_text() == "hello"
    assert not (tmp_path / "evil.txt").exists()


def test_ingest_tar_slip_and_symlink(tmp_path):
    from app.ingest import safe_extract_archive

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("good.txt")
        payload = b"hello"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
        evil = tarfile.TarInfo("../../evil.txt")
        evil.size = 3
        tf.addfile(evil, io.BytesIO(b"pwn"))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    dest = tmp_path / "out"
    res = safe_extract_archive(buf.getvalue(), dest)
    assert res.value == ["good.txt"]
    assert len(res.errors) == 2
    assert not (tmp_path / "evil.txt").exists()
    assert not (dest / "link").exists()


def test_ingest_malformed_archive_never_raises(tmp_path):
    from app.ingest import read_archive_members_bounded, safe_extract_archive

    for junk in (b"", b"not an archive", b"PK\x03\x04garbage"):
        res = read_archive_members_bounded(junk)
        assert res.value in (None, {}) and res.errors
        res = safe_extract_archive(junk, tmp_path / "o")
        assert res.value in (None, []) and res.errors


def test_ingest_json_depth_size_and_constants():
    from app.ingest import parse_json_bounded

    assert parse_json_bounded('{"a": [1, 2]}').value == {"a": [1, 2]}
    deep = "[" * 200 + "]" * 200
    res = parse_json_bounded(deep, max_depth=32)
    assert res.value is None and res.errors
    res = parse_json_bounded('{"a": NaN}')
    assert res.value is None and res.errors
    res = parse_json_bounded('{"a": ' + "9" * 5000 + "}")
    assert res.value is None and res.errors
    res = parse_json_bounded(b"x" * 10000, max_bytes=100)
    assert res.value is None and res.truncated
    res = parse_json_bounded("{not json")
    assert res.value is None and res.errors


def test_ingest_yaml_subset_and_billion_laughs():
    from app.ingest import parse_yaml_bounded

    res = parse_yaml_bounded("a:\n  b: [1, 2]\nflag: true\n")
    assert res.value == {"a": {"b": [1, 2]}, "flag": True}
    laughs = ("a: &a [\"lol\",\"lol\",\"lol\"]\n"
              "b: &b [*a,*a,*a]\nc: [*b,*b,*b]\n")
    res = parse_yaml_bounded(laughs)
    assert res.value is None and res.errors
    res = parse_yaml_bounded("x: !!python/object/apply:os.system ['id']\n")
    assert res.value is None and res.errors
    deep = "".join("  " * i + f"k{i}:\n" for i in range(80))
    res = parse_yaml_bounded(deep, max_depth=16)
    assert res.value is None and res.errors
    res = parse_yaml_bounded("a: [1,\n")
    assert res.value is None and res.errors


def test_ingest_xml_xxe_and_billion_laughs():
    from app.ingest import parse_xml_bounded

    res = parse_xml_bounded(
        '<?xml version="1.0" encoding="utf-8"?><root><a>1</a></root>')
    assert res.value is not None and res.value.tag == "root"
    xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM '
           '"file:///etc/passwd">]><r>&x;</r>')
    res = parse_xml_bounded(xxe)
    assert res.value is None and res.errors
    laughs = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
              '<!ENTITY lol2 "&lol;&lol;&lol;">]><lolz>&lol2;</lolz>')
    res = parse_xml_bounded(laughs)
    assert res.value is None and res.errors
    deep = "<a>" * 200 + "</a>" * 200
    res = parse_xml_bounded(deep, max_depth=32)
    assert res.value is None and res.errors
    res = parse_xml_bounded("<root><unclosed>")
    assert res.value is None and res.errors
    res = parse_xml_bounded("<root/>" + " " * 10000, max_bytes=100)
    assert res.value is None and res.truncated


def test_ingest_decode_and_flatten_bounds():
    from app.ingest import decode_text_bounded, flatten_to_lines

    assert decode_text_bounded(b"hello").value == "hello"
    assert decode_text_bounded("héllo".encode("utf-16")).value == "héllo"
    res = decode_text_bounded(b"x" * 1000, max_chars=10)
    assert len(res.value) == 10 and res.truncated
    res = decode_text_bounded(b"\xff\xfe\x00bad")
    assert isinstance(res.value, str)  # never raises

    data = {"a": {"b": [1, "two\nlines", {"c": True}]}, "d": None}
    lines = flatten_to_lines(data).value
    assert any("a.b[0] = 1" in ln for ln in lines)
    assert any(ln == "a.b[2].c = true" for ln in lines)
    cyclic: dict = {}
    cyclic["self"] = cyclic
    res = flatten_to_lines(cyclic, max_lines=50)
    assert res.value is not None and len(res.value) <= 50
    res = flatten_to_lines({"k": "v" * 5000}, max_line_chars=100)
    assert all(len(ln) <= 100 for ln in res.value) and res.truncated


# ------------------------------------------------------------------ harness
def _finding(sev, kind, tier="observed", title="t"):
    from app.models import Finding, Severity

    return Finding(severity=Severity[sev], category="x", title=title,
                   description="d", metadata={"kind": kind}, tier=tier)


def test_harness_check_id_severity_tier_scoring():
    from tests.groundtruth_specialists import (
        ExpectedIssue, PlantedCase, score_planted_case)

    case = PlantedCase("demo", "ids", lambda: [
        _finding("HIGH", "demo-right"),
        _finding("LOW", "demo-weak"),
        _finding("CRITICAL", "demo-overclaimed", tier="proof-gated"),
        _finding("HIGH", "demo-other", title="right words here"),
    ], (
        ExpectedIssue("right id", check_ids=("demo-right",),
                      min_severity="MEDIUM", tier_ceiling="observed"),
        ExpectedIssue("weak severity", check_ids=("demo-weak",),
                      min_severity="MEDIUM"),
        ExpectedIssue("tier overclaim", check_ids=("demo-overclaimed",),
                      tier_ceiling="observed"),
        # right words, wrong check id: must NOT count
        ExpectedIssue("wrong id", keywords=("right words",),
                      check_ids=("demo-absent",)),
        # legacy keyword fallback still works
        ("legacy", ("right words",)),
    ))
    score = score_planted_case(case)
    assert score.planted == 5
    assert score.found == 2  # right id + legacy
    assert len(score.missed) == 3
    assert score.severity_checked == 2
    assert score.severity_correct == 1
    assert score.severity_accuracy == 0.5


def test_harness_trap_scoring_and_report():
    from tests.groundtruth_specialists import (
        ModuleScore, TrapCase, format_report, score_trap_case)

    clean = TrapCase("demo", "safe-lookalike",
                     lambda: [_finding("LOW", "demo-note")],
                     note="looks bad, is safe")
    score = score_trap_case(clean)
    assert score.traps == 1 and score.trap_fp_count == 0

    noisy = TrapCase("demo", "noisy",
                     lambda: [_finding("MEDIUM", "demo-fp", title="FP!")])
    score = score_trap_case(noisy)
    assert score.trap_fp_count == 1
    assert "FP!" in score.trap_false_positives[0]

    report = format_report({"demo": ModuleScore("demo", traps=2,
                                                trap_findings=1)})
    assert "trap" in report.lower()


def test_first_trap_set_passes():
    from collections import Counter

    from tests.groundtruth_specialists import TRAPS, run_groundtruth

    per_lane = Counter(t.module for t in TRAPS)
    assert sum(1 for n in per_lane.values() if n >= 3) >= 5, per_lane
    scores = run_groundtruth()
    for lane, n in per_lane.items():
        assert scores[lane].traps == n
        assert scores[lane].trap_fp_count == 0, (
            lane, scores[lane].trap_false_positives)
