"""Wave 12 dogfood on unfriendly repos FP fixes.

Measured on Django 6.1.4 sdist / Scrapy 2.20.0 sdist / axios 1.13.2
npm tarball x sast/supply/cicd/privacy: 157 findings, 17 FP, 80
duplicate noise. FP classes: SAST framework-param source treating
object/helper params as request data (4 HIGH on Django), auth-gated
by-design eval at CRITICAL (Scrapy remote_control, noqa: S307),
secret hand-off on *_field_name identifiers (9 INFO), cicd
no-pipeline MEDIUM on release artifacts that never ship .github
(3), supply missing-hash reported per package for one pinned docs
requirements file (80 MEDIUM for one issue).
"""


def _ids(result):
    return [f.metadata.get("check_id") for f in result.findings]


# ---------------------------------------------------------------- SAST
def test_sast_object_param_after_request_is_not_request_data():
    from app.sast_whitebox import analyze_sast

    # render_flatpage(request, f): f is a DB model object passed by
    # internal callers, not a URL kwarg (those are str/int). Attribute
    # data access proves it is an object.
    src = ("from django.http import HttpResponse\n"
           "from django.utils.safestring import mark_safe\n"
           "def render_page(request, page):\n"
           "    if page.registration_required:\n"
           "        return HttpResponse('login')\n"
           "    page.title = mark_safe(page.title)\n"
           "    return HttpResponse(page.content)\n")
    result = analyze_sast({"views.py": src})
    assert "sast.xss_taint" not in _ids(result), _ids(result)


def test_sast_string_param_after_request_stays_tainted():
    from app.sast_whitebox import analyze_sast

    # A plain string URL kwarg reaching mark_safe stays HIGH.
    src = ("from django.http import HttpResponse\n"
           "from django.utils.safestring import mark_safe\n"
           "def greet(request, name):\n"
           "    return HttpResponse(mark_safe(name.upper()))\n")
    result = analyze_sast({"views.py": src})
    hits = [f for f in result.findings
            if f.metadata.get("check_id") == "sast.xss_taint"]
    assert hits and hits[0].severity.value == "HIGH", _ids(result)


def test_sast_template_render_sanitizes_xss():
    from app.sast_whitebox import analyze_sast

    # django.shortcuts.render shape: template_name is developer input,
    # render_to_string autoescapes context; HttpResponse of the result
    # is the canonical safe pattern.
    src = ("from django.http import HttpResponse\n"
           "from django.template import loader\n"
           "def render(request, template_name, context=None):\n"
           "    content = loader.render_to_string(\n"
           "        template_name, context, request)\n"
           "    return HttpResponse(content)\n")
    result = analyze_sast({"shortcuts.py": src})
    assert "sast.xss_taint" not in _ids(result), _ids(result)


def test_sast_noqa_security_code_downgrades_to_info():
    from app.sast_whitebox import analyze_sast

    src = ("async def handle(request):\n"
           "    body = await request.json()\n"
           "    return eval(body['code'], {})  "
           "# noqa: S307 - arbitrary code by design\n")
    result = analyze_sast({"remote_control.py": src})
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "sast.code_injection_taint"]
    assert hits and hits[0].severity.value == "INFO", [
        (f.metadata.get("check_id"), f.severity.value)
        for f in result.findings]
    # Without the acknowledgement it stays CRITICAL.
    plain = analyze_sast({"x.py": src.replace(
        "  # noqa: S307 - arbitrary code by design", "")})
    hits = [f for f in plain.findings
            if f.metadata.get("check_id")
            == "sast.code_injection_taint"]
    assert hits and hits[0].severity.value == "CRITICAL"


def test_sast_secret_field_name_is_not_a_secret():
    from app.sast_whitebox import analyze_sast

    src = ("class Form:\n"
           "    password1_field_name = 'password1'\n"
           "    password_field = 'password'\n"
           "    api_key = 'sk-live-9f27c1ab44de'\n")
    result = analyze_sast({"forms.py": src})
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "sast.hardcoded_secret_handoff"]
    assert len(hits) == 1, [f.description for f in hits]
    assert "api_key" in hits[0].description


# -------------------------------------------------------------- supply
def test_supply_missing_hash_aggregated_per_manifest():
    from app.supply_chain import analyse_supply_chain_files

    reqs = "".join(f"pkg{i}==1.0.{i}\n" for i in range(12))
    result = analyse_supply_chain_files(
        {"docs/requirements.txt": reqs})
    hits = [i for i in result.issues
            if i.kind == "lockfile-missing-integrity"]
    assert len(hits) == 1, [(i.kind, i.package) for i in result.issues]
    assert "12" in hits[0].title
    assert len(hits[0].metadata.get("packages", [])) == 12


def test_supply_missing_hash_small_manifest_stays_per_package():
    from app.supply_chain import analyse_supply_chain_files

    result = analyse_supply_chain_files(
        {"requirements.txt": "requests==2.32.0\nflask==3.0.0\n"})
    hits = [i for i in result.issues
            if i.kind == "lockfile-missing-integrity"]
    assert {i.package for i in hits} == {"requests", "flask"}


# ---------------------------------------------------------------- cicd
def test_cicd_release_artifact_no_pipeline_is_info(tmp_path):
    from app.cicd_pipeline import analyze_cicd_pipeline_paths

    (tmp_path / "PKG-INFO").write_text(
        "Metadata-Version: 2.1\nName: example\nVersion: 1.0\n")
    (tmp_path / "mod.py").write_text("x = 1\n")
    result = analyze_cicd_pipeline_paths([str(tmp_path)])
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "cicd_pipeline.no_pipeline_found"]
    assert hits and hits[0].severity.value == "INFO", [
        (f.metadata.get("check_id"), f.severity.value)
        for f in result.findings]


def test_cicd_plain_dir_no_pipeline_stays_medium(tmp_path):
    from app.cicd_pipeline import analyze_cicd_pipeline_paths

    (tmp_path / "mod.py").write_text("x = 1\n")
    result = analyze_cicd_pipeline_paths([str(tmp_path)])
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "cicd_pipeline.no_pipeline_found"]
    assert hits and hits[0].severity.value == "MEDIUM"
