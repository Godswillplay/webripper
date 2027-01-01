"""Wave51: JS-sink noise from vendored/source-map code."""
from app.models import FileResult, RipReport, RipperSettings
from app.scanners.javascript import JavaScriptScanner


def _scan(tmp_path, files):
    report = RipReport(url="https://example.com")
    for rel, url, body in files:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        report.files.append(FileResult(url=url, local_path=str(p),
                                       content_type="application/javascript"))
    return JavaScriptScanner(report, RipperSettings(url="https://example.com")).scan()


def test_vendored_node_modules_and_swagger_suppressed(tmp_path):
    vendor = (
        "var g = Function(\"return this\")();\n"
        "el.innerHTML = markup;\n"
        "global.addEventListener('message', listener, false);\n"
        "eval(code);\n"
    )
    res = _scan(tmp_path, [
        ("_sourcemap/webpack_/node_modules/react-dom/lib/ReactMount.js",
         "webpack:///./node_modules/react-dom/lib/ReactMount.js", vendor),
        ("swagger/swagger-ui-bundle.js",
         "https://example.com/swagger/swagger-ui-bundle.js", vendor),
    ])
    assert res.findings == []


def test_first_party_sinks_retained_safe_idioms_quiet(tmp_path):
    body = (
        "var g = Function(\"return this\")();\n"
        "// fn: Function(),\n"
        "var location = null;\n"
        "window.open('disclaimer.htm?url=http://example.com', '_blank');\n"
        "el.innerHTML = location.search;\n"
        "eval(location.hash);\n"
        "var f = new Function(userInput);\n"
        "location.href = nextUrl;\n"
    )
    res = _scan(tmp_path, [("app.js", "https://example.com/app.js", body)])
    titles = [f.title for f in res.findings]
    assert titles.count("innerHTML assignment") == 1
    assert titles.count("eval() call") == 1
    assert titles.count("Function() constructor") == 1  # only dynamic one
    assert titles.count("location.href assignment from input") == 1


def test_sourcemap_first_party_src_still_scanned(tmp_path):
    res = _scan(tmp_path, [
        ("_sourcemap/webpack_/src/app.js",
         "webpack:///./src/app.js",
         "el.innerHTML = location.hash;\n"),
    ])
    assert [f.title for f in res.findings] == ["innerHTML assignment"]
