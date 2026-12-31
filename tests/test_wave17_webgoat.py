"""Wave17: SSRF / deserialization / upload-traversal live shapes.

Live shapes measured on WebGoat 2023.8 (fresh DB): SSRF fetch forms
are whitelisted (loopback rejected; a page-named sibling resource
and a page-named fetch URL flip); the deserialization form token is
empty, the page prints the Serializable gadget class (stale UID)
and asks for a timed delay; path-traversal lessons are multipart
file forms (file part renamed to the input id) where traversal in
a text field, the filename, or a zip entry flips the oracle.
Secure twins must stay silent.
"""
from __future__ import annotations

import base64
import http.server
import io
import json
import re
import struct
import threading
import time
import urllib.parse
import zipfile

from app.models import (Finding, ReconReport, RipperSettings, RipReport,
                        ScanResult, Severity)

_STATE: dict = {}

_CLASS_SOURCE = (
    "package org.example.insecure.framework; "
    "public class TaskHolder implements Serializable { "
    "private static final long serialVersionUID = 1; "
    "private String taskName; private String taskAction; "
    "private LocalDateTime requestedExecutionTime; } "
    "rO0ABXQAVklmIHlvdSBkZXNlcmlhbGl6ZSBtZSBkb3du "
    "Try to change this serialized object in order to delay the "
    "page response for exactly 3 seconds.")

_PAGES = {
    "/ctx/Ssrf.page": (
        "<html>Find and modify the request to display Jerry. "
        "Change the request so the server gets information from "
        "http://fetch.example.test "
        '<form method="POST" action="/ctx/ssrf/task1">'
        '<input type="hidden" name="url" value="images/tom.png">'
        "</form>"
        '<form method="POST" action="/ctx/ssrf/task2">'
        '<input type="hidden" name="url" value="images/cat.png">'
        "</form>"
        '<form method="POST" action="/ctx/ssrf/safe">'
        '<input type="hidden" name="url" value="images/cat.png">'
        "</form></html>"),
    "/ctx/Deser.page": (
        "<html>" + _CLASS_SOURCE +
        '<form method="POST" action="/ctx/deser/task">'
        '<textarea name="token"></textarea></form></html>'),
    "/ctx/DeserSafe.page": (
        "<html>" + _CLASS_SOURCE +
        '<form method="POST" action="/ctx/deser-safe/task">'
        '<textarea name="token"></textarea></form></html>'),
    "/ctx/Trav.page": (
        "<html>Upload location /srv/app/uploads/wruser/wruser.jpg "
        '<form method="POST" action="/ctx/trav/profile-upload">'
        '<input type="file" name="uploadedFile" id="uploadedFile">'
        '<input type="text" name="fullName" value="test">'
        '<input type="email" name="email" value="test@test.com">'
        '<input type="password" name="password" value="test">'
        "</form>"
        '<form method="POST" action="/ctx/trav/profile-upload-fix">'
        '<input type="file" name="uploadedFile" '
        'id="uploadedFileFix">'
        '<input type="text" name="fullName" id="fullNameFix" value="test">'
        '<input type="email" name="email" id="emailFix" value="test@test.com">'
        '<input type="password" name="password" id="passwordFix" value="test">'
        "</form>"
        '<form method="POST" action="/ctx/trav/remove-user-input">'
        '<input type="file" name="uploadedFile" '
        'id="uploadedFileRemove">'
        '<input type="text" name="fullName" value="test">'
        '<input type="email" name="email" value="test@test.com">'
        '<input type="password" name="password" value="test">'
        "</form>"
        '<form method="POST" action="/ctx/trav/zip-slip">'
        '<input type="file" name="uploadedFile" '
        'id="uploadedFileZipSlip">'
        '<input type="text" name="fullName" value="test">'
        '<input type="email" name="email" value="test@test.com">'
        '<input type="password" name="password" value="test">'
        "</form>"
        '<form method="POST" action="/ctx/trav/safe-upload">'
        '<input type="file" name="uploadedFile" '
        'id="uploadedFileSafe">'
        '<input type="text" name="fullName" value="test">'
        '<input type="email" name="email" value="test@test.com">'
        '<input type="password" name="password" value="test">'
        "</form></html>"),
}

_PAGE_FOR = {}
for _page, _actions in {
        "/ctx/Ssrf.page": ["/ctx/ssrf/task1", "/ctx/ssrf/task2",
                           "/ctx/ssrf/safe"],
        "/ctx/Deser.page": ["/ctx/deser/task"],
        "/ctx/DeserSafe.page": ["/ctx/deser-safe/task"],
        "/ctx/Trav.page": ["/ctx/trav/profile-upload",
                           "/ctx/trav/profile-upload-fix",
                           "/ctx/trav/remove-user-input",
                           "/ctx/trav/zip-slip",
                           "/ctx/trav/safe-upload"]}.items():
    for _a in _actions:
        _PAGE_FOR[_a] = _page

_FILE_PART = {
    "/ctx/trav/profile-upload": "uploadedFile",
    "/ctx/trav/profile-upload-fix": "uploadedFileFix",
    "/ctx/trav/remove-user-input": "uploadedFileRemove",
    "/ctx/trav/zip-slip": "uploadedFileZipSlip",
    "/ctx/trav/safe-upload": "uploadedFileSafe",
}


def _assignment(completed):
    return json.dumps({"lessonCompleted": completed,
                       "feedback": "congratulations" if completed
                       else "try again",
                       "output": None, "attemptWasMade": True})


def _multipart(raw, ctype):
    boundary = ctype.split("boundary=")[-1].strip().encode()
    parts = {}
    for chunk in raw.split(b"--" + boundary):
        if b"\r\n\r\n" not in chunk:
            continue
        head, body = chunk.split(b"\r\n\r\n", 1)
        name_m = re.search(rb'name="([^"]+)"', head)
        if not name_m:
            continue
        file_m = re.search(rb'filename="([^"]*)"', head)
        parts[name_m.group(1).decode()] = (
            file_m.group(1).decode() if file_m else None,
            body.rstrip(b"\r\n"))
    return parts


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _primed(self, path):
        page = _PAGE_FOR.get(path)
        return page is None or _STATE.get(
            self.headers.get("Cookie") or "") == page

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p in _PAGES:
            _STATE[self.headers.get("Cookie") or ""] = p
            return self._send(200, _PAGES[p], "text/html")
        return self._send(404, _assignment(False))

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type") or ""
        if not self._primed(p):
            return self._send(500, '{"error":"no context"}')
        if p.startswith("/ctx/trav/"):
            return self._upload(p, raw, ctype)
        flat = {k: v[0] for k, v in urllib.parse.parse_qs(
            raw.decode("utf-8", "ignore"),
            keep_blank_values=True).items()}
        if p == "/ctx/ssrf/task1":
            return self._send(200, _assignment(
                flat.get("url") == "images/jerry.png"))
        if p == "/ctx/ssrf/task2":
            return self._send(200, _assignment(
                flat.get("url") == "http://fetch.example.test"))
        if p == "/ctx/ssrf/safe":
            return self._send(200, _assignment(False))
        if p in ("/ctx/deser/task", "/ctx/deser-safe/task"):
            return self._deser(p, flat.get("token") or "")
        return self._send(404, _assignment(False))

    def _deser(self, p, token):
        try:
            stream = base64.b64decode(token)
        except Exception:
            stream = b""
        # Live shape: printed UID is stale; only UID 2 is accepted,
        # and the action field is executed on deserialize.
        uid = None
        marker = b"org.example.insecure.framework.TaskHolder"
        if marker in stream:
            start = stream.index(marker) + len(marker)
            uid = struct.unpack(">q", stream[start:start + 8])[0]
        if p == "/ctx/deser/task" and uid == 2 and b"sleep 3" in stream:
            time.sleep(3)
            return self._send(200, _assignment(True))
        return self._send(200, _assignment(False))

    def _upload(self, p, raw, ctype):
        parts = _multipart(raw, ctype)
        part = _FILE_PART[p]
        if part not in parts:
            return self._send(400, _assignment(False))
        filename, content = parts[part]
        # Live fix form renames text parts to their ids via JS.
        full_key = "fullNameFix" if p.endswith(
            "/profile-upload-fix") else "fullName"
        full = parts.get(full_key, (None, b""))[1].decode()
        ok = False
        if p.endswith("/profile-upload"):
            ok = full.startswith("../") and ".." not in full[3:]
        elif p.endswith("/profile-upload-fix"):
            # Fix removes ../ once; ....// bypasses it.
            ok = full.replace("../", "", 1).startswith("../")
        elif p.endswith("/remove-user-input"):
            ok = (filename or "").startswith("../")
        elif p.endswith("/zip-slip"):
            try:
                with zipfile.ZipFile(io.BytesIO(content)) as archive:
                    ok = any(
                        name.startswith("../")
                        and name.endswith("wruser/wruser.jpg")
                        for name in archive.namelist())
            except Exception:
                ok = False
        return self._send(200, _assignment(ok))


def _serve():
    _STATE.clear()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _catalog_finding(base, action, method, fields, page):
    return Finding(
        severity=Severity.INFO, category="endpoints",
        title=action, description="x", url=base + action,
        metadata={"method": method, "discovery_priority": 10,
                  "catalog_form": True, "page_url": base + page,
                  "params": [f["name"] for f in fields],
                  "content_type": "form" if method == "POST"
                  else "query",
                  "forms": [{"action": base + action,
                             "method": method, "fields": fields}]})


def _run(srv):
    from app.scanners.vulns import VulnScanner
    from app.validation.engine import ValidationEngine

    base = f"http://127.0.0.1:{srv.server_port}/ctx"
    settings = RipperSettings(url=base, auth_cookie="session=ok",
                              authorized=True, timeout=10, delay=0)
    scanner = VulnScanner(RipReport(url=base), settings)
    recon = ReconReport(url=base)
    sr = ScanResult(scanner_name="spa_catalog", description="",
                    scan_time=0)
    F = lambda n, v="", t="text": {"name": n, "type": t, "value": v}
    sr.findings = [
        _catalog_finding(base, "/ssrf/task1", "POST",
                         [F("url", "images/tom.png", "hidden")],
                         "/Ssrf.page"),
        _catalog_finding(base, "/ssrf/task2", "POST",
                         [F("url", "images/cat.png", "hidden")],
                         "/Ssrf.page"),
        _catalog_finding(base, "/ssrf/safe", "POST",
                         [F("url", "images/cat.png", "hidden")],
                         "/Ssrf.page"),
        _catalog_finding(base, "/deser/task", "POST",
                         [F("token", "", "textarea")], "/Deser.page"),
        _catalog_finding(base, "/deser-safe/task", "POST",
                         [F("token", "", "textarea")],
                         "/DeserSafe.page"),
        _catalog_finding(base, "/trav/profile-upload", "POST",
                         [F("fullName", "test")], "/Trav.page"),
    ]
    recon.scan_results.append(sr)
    scanner._recon = recon
    result = scanner.scan()
    recon2 = ReconReport(url=base)
    recon2.scan_results.append(result)
    ValidationEngine(settings).validate_report(recon2)
    return [f for f in result.findings if f.confidence == "VERIFIED"]


def test_live_shapes_verified_generically():
    srv = _serve()
    try:
        verified = _run(srv)
        titles = [f.title for f in verified]
        for prefix, frag in [
                ("SSRF", "ssrf/task1"), ("SSRF", "ssrf/task2"),
                ("Deserialization", "deser/task"),
                ("Path Traversal", "trav/profile-upload"),
                ("Path Traversal", "trav/profile-upload-fix"),
                ("Path Traversal", "trav/remove-user-input"),
                ("Zip Slip", "trav/zip-slip")]:
            assert any(t.startswith(prefix) and frag in t
                       for t in titles), (prefix, frag, titles)
        for frag in ("ssrf/safe", "deser-safe", "safe-upload"):
            assert not any(frag in t for t in titles), titles
        for f in verified:
            proof = (f.metadata or {}).get("proof") or {}
            assert proof.get("validator") == "assignment_proof"
            assert proof.get("evidence_quote") in \
                proof["response"]["body_snippet"], f.title
            assert proof.get("controls"), f.title
    finally:
        srv.shutdown(); srv.server_close()


def test_wave17_helpers_pure():
    from app.assignment_proof import (build_java_serialized,
                                      delay_seconds,
                                      java_uid_candidates,
                                      multipart_forms,
                                      parse_java_serializable,
                                      ssrf_page_urls,
                                      ssrf_sibling_candidates,
                                      zip_slip_entries)

    page = _PAGES["/ctx/Ssrf.page"]
    assert "images/jerry.png" in ssrf_sibling_candidates(
        "images/tom.png", page)
    assert ssrf_page_urls(page, "http://127.0.0.1/ctx") == [
        "http://fetch.example.test"]
    assert ssrf_sibling_candidates("http://x.test/a.png", page) == []
    info = parse_java_serializable(_PAGES["/ctx/Deser.page"])
    assert info["class"] == "TaskHolder" and info["uid"] == 1
    assert ("String", "taskAction") in info["fields"]
    assert java_uid_candidates(1)[:2] == [1, 2]
    token = build_java_serialized(info, 2, "sleep 3")
    stream = base64.b64decode(token)
    assert stream.startswith(b"\xac\xed\x00\x05")
    assert b"sleep 3" in stream and b"java.time.Ser" in stream
    assert delay_seconds(_PAGES["/ctx/Deser.page"]) == 3
    forms = multipart_forms(_PAGES["/ctx/Trav.page"],
                            "http://127.0.0.1/ctx/Trav.page")
    assert len(forms) == 5
    assert forms[1]["fields"][0]["id"] == "uploadedFileFix"
    entries = zip_slip_entries(_PAGES["/ctx/Trav.page"], "wr.png")
    assert entries[0].endswith("srv/app/uploads/wruser/wruser.jpg")
