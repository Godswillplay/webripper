"""Wave55 generic GraphQL argument-injection depth (own fixture, not DVGA):
cmdi / SSRF-to-loopback-canary / stored-XSS via mutation+readback /
traversal-file args / JWT forge / weak login creds / GraphiQL sibling /
stack traces. Hardened twin is the negative control; deep active probes
require authorized=True and must clean up disposable objects."""
import base64, html, http.server, json, re, threading, urllib.parse, urllib.request
from app.models import RipReport, RipperSettings
from app.scanners.graphql import GraphQLScanner


def _t(name, kind="OBJECT", of=None):
    return {"name": name, "kind": kind, "ofType": of}


def _f(name, args, ret):
    return {"name": name, "args": [{"name": a, "type": _t(t, "SCALAR")} for a, t in args],
            "type": ret}


S, I, B = _t("String", "SCALAR"), _t("Int", "SCALAR"), _t("Boolean", "SCALAR")
INTRO = {"data": {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
    "subscriptionType": None,
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            _f("notes", [("public", "Boolean"), ("limit", "Int"), ("filter", "String")],
               _t(None, "LIST", _t("Note"))),
            _f("note", [("id", "Int"), ("title", "String")], _t("Note")),
            _f("systemDebug", [("arg", "String")], S),
            _f("diagnostics", [("username", "String"), ("password", "String"),
                               ("cmd", "String")], S),
            _f("me", [("token", "String")], _t("User")),
        ]},
        {"name": "Mutation", "kind": "OBJECT", "fields": [
            _f("createNote", [("title", "String"), ("content", "String"),
                              ("public", "Boolean")], _t("CreateNotePayload")),
            _f("deleteNote", [("id", "Int")], _t("DeletePayload")),
            _f("uploadFile", [("filename", "String"), ("content", "String")],
               _t("UploadPayload")),
            _f("importUrl", [("host", "String"), ("port", "Int"), ("path", "String"),
                             ("scheme", "String")], _t("ImportPayload")),
            _f("login", [("username", "String"), ("password", "String")],
               _t("LoginPayload")),
        ]},
        {"name": "Note", "kind": "OBJECT", "fields": [
            _f("id", [], I), _f("title", [], S), _f("content", [], S)]},
        {"name": "User", "kind": "OBJECT", "fields": [
            _f("id", [], I), _f("username", [], S), _f("email", [], S)]},
        {"name": "CreateNotePayload", "kind": "OBJECT", "fields": [
            _f("note", [], _t("Note"))]},
        {"name": "DeletePayload", "kind": "OBJECT", "fields": [_f("result", [], B)]},
        {"name": "UploadPayload", "kind": "OBJECT", "fields": [_f("result", [], S)]},
        {"name": "ImportPayload", "kind": "OBJECT", "fields": [_f("result", [], S)]},
        {"name": "LoginPayload", "kind": "OBJECT", "fields": [_f("accessToken", [], S)]},
        {"name": "String", "kind": "SCALAR", "fields": None},
        {"name": "Int", "kind": "SCALAR", "fields": None},
        {"name": "Boolean", "kind": "SCALAR", "fields": None},
    ]}}}

STATE = {}


def _state(prefix):
    return STATE.setdefault(prefix, {
        "notes": [{"id": 1, "title": "seed", "content": "seed body"}],
        "next_id": 2, "files": {}, "mutations": 0})


def _arg(q, name):
    m = re.search(rf'{name}:\s*"((?:[^"\\]|\\.)*)"', q)
    if m:
        try:
            return json.loads(f'"{m.group(1)}"')
        except Exception:
            return m.group(1)
    m = re.search(rf"{name}:\s*(-?\d+|true|false)", q)
    return m.group(1) if m else None


def _cmdi_out(value):
    m = re.search(r"echo\s+WR\$\(\((\d+)\*(\d+)\)\)WR", value or "")
    return f"WR{int(m.group(1)) * int(m.group(2))}WR" if m else None


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ct="application/json"):
        b = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)

    @property
    def prefix(self):
        return "/hardened" if self.path.startswith("/hardened") else "/vuln"

    @property
    def hardened(self):
        return self.prefix == "/hardened"

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if qs.get("query"):
            return self._send(200, {"data": {"__typename": "Query"}})
        if path.endswith("/graphiql"):
            if self.hardened:
                return self._send(404, {"errors": [{"message": "not found"}]})
            return self._send(200, "<html><title>GraphiQL</title>"
                              "<div id='graphiql'>GraphiQL IDE</div></html>", "text/html")
        # Traversal-written file is web-readable at the app root (vuln only).
        st = _state(self.prefix)
        name = path.rsplit("/", 1)[-1]
        if not self.hardened and name in st["files"] and st["files"][name][1]:
            return self._send(200, st["files"][name][0], "text/plain")
        return self._send(404, {"errors": [{"message": "not found"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"null")
        if isinstance(body, list):
            return self._send(200, [{"data": {"__typename": "Query"}} for _ in body])
        q = (body or {}).get("query", "")
        st = _state(self.prefix)
        if "__schema" in q:
            return self._send(200, INTRO)
        if self.path.endswith("/graphiql") and (
                "webripperUnknownDirective" in q or q.strip().endswith("{ __typename")):
            if self.hardened:
                return self._send(400, {"errors": [{"message": "Unknown directive"}]})
            return self._send(500, {"errors": [{"message": "boom", "extensions": {
                "exception": {"stack": "Traceback (most recent call last):\n"
                                       "  File \"/srv/app/resolvers.py\", line 42, in resolve"}}}]})
        if "a0:" in q:
            return self._send(200, {"data": {f"a{i}": "Query" for i in range(20)}})
        if q.strip().startswith("mutation"):
            st["mutations"] += 1
        # --- mutations ---
        if "createNote" in q:
            note = {"id": st["next_id"], "title": _arg(q, "title") or "",
                    "content": _arg(q, "content") or ""}
            st["next_id"] += 1; st["notes"].append(note)
            return self._send(200, {"data": {"createNote": {"note": note}}})
        if "deleteNote" in q:
            nid = int(_arg(q, "id") or 0)
            before = len(st["notes"])
            st["notes"] = [n for n in st["notes"] if n["id"] != nid]
            return self._send(200, {"data": {"deleteNote": {"result": len(st["notes"]) < before}}})
        if "uploadFile" in q:
            fn, content = _arg(q, "filename") or "", _arg(q, "content") or ""
            traversal = ".." in fn
            if self.hardened and traversal:
                return self._send(200, {"data": {"uploadFile": {"result": "rejected: bad filename"}},
                                        "errors": [{"message": "invalid filename"}]})
            st["files"][fn.rsplit("/", 1)[-1]] = (content, traversal)
            return self._send(200, {"data": {"uploadFile": {"result": content}}})
        if "importUrl" in q:
            host, port = _arg(q, "host") or "", _arg(q, "port") or "80"
            path, scheme = _arg(q, "path") or "/", _arg(q, "scheme") or "http"
            out = None if self.hardened else _cmdi_out(host)
            if out:
                result = out
            elif self.hardened and host in ("127.0.0.1", "localhost"):
                result = "blocked: private address"
            else:
                try:
                    with urllib.request.urlopen(
                            f"{scheme}://{host}:{port}{path}", timeout=3) as r:
                        result = r.read().decode()[:500]
                except Exception as e:
                    result = f"fetch error: {e}"
            note = {"id": st["next_id"], "title": "Imported", "content": result}
            st["next_id"] += 1; st["notes"].append(note)
            return self._send(200, {"data": {"importUrl": {"result": result}}})
        if "login" in q:
            user, pw = _arg(q, "username"), _arg(q, "password")
            ok = (user == "admin" and pw == ("Str0ng!pass" if self.hardened else "changeme"))
            if ok:
                return self._send(200, {"data": {"login": {"accessToken": "tok-abc123"}}})
            return self._send(200, {"data": {"login": None},
                                    "errors": [{"message": "Authentication Failure"}]})
        # --- queries ---
        if "systemDebug" in q:
            out = None if self.hardened else _cmdi_out(_arg(q, "arg"))
            return self._send(200, {"data": {"systemDebug": out or "ps output ok"}})
        if "diagnostics" in q:
            user, pw, cmd = _arg(q, "username"), _arg(q, "password"), _arg(q, "cmd")
            if user == "admin" and pw == "changeme" and not self.hardened:
                return self._send(200, {"data": {"diagnostics": _cmdi_out(cmd) or "diag ok"}})
            return self._send(200, {"data": {"diagnostics": "Password Incorrect"}})
        if re.search(r"\bme\s*\(", q):
            token = _arg(q, "token") or ""
            ident = None
            try:
                payload = token.split(".")[1]
                ident = json.loads(base64.urlsafe_b64decode(
                    payload + "=" * (-len(payload) % 4))).get("identity")
            except Exception:
                pass
            if ident and not self.hardened:
                return self._send(200, {"data": {"me": {
                    "id": 1, "username": ident, "email": f"{ident}@example.local"}}})
            return self._send(200, {"data": {"me": None},
                                    "errors": [{"message": "invalid token"}]})
        if "notes" in q:
            if "filter" in q and _arg(q, "filter") not in (None,):
                return self._send(200, {"data": {"notes": []}})
            notes = [dict(n) for n in st["notes"]]
            if self.hardened:
                for n in notes:
                    n["title"] = html.escape(n["title"]); n["content"] = html.escape(n["content"])
            return self._send(200, {"data": {"notes": notes}})
        if re.search(r"\bnote\s*\(", q):
            nid, title = _arg(q, "id"), _arg(q, "title")
            found = next((n for n in st["notes"]
                          if (nid and str(n["id"]) == str(nid)) or (title and n["title"] == title)),
                         None)
            if found and self.hardened:
                found = {**found, "title": html.escape(found["title"]),
                         "content": html.escape(found["content"])}
            return self._send(200, {"data": {"note": found}})
        return self._send(200, {"data": {"__typename": "Query"}})


import pytest


@pytest.fixture(scope="module")
def srv():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown(); s.server_close()


def _scan(url, authorized=True):
    return GraphQLScanner(RipReport(url=url),
                          RipperSettings(url=url, timeout=5, authorized=authorized)).scan()


DEEP = ["Command Injection", "Server-Side Request Forgery", "Stored Cross-Site Scripting",
        "Path Traversal", "JWT", "Weak", "GraphiQL", "Stack Trace"]


def test_deep_audits_fire_on_vulnerable(srv):
    findings = _scan(f"{srv}/vuln/graphql").findings
    titles = [f.title for f in findings]
    for frag in DEEP:
        assert any(frag.lower() in t.lower() for t in titles), f"missing {frag}: {titles}"
    cmdi = [t for t in titles if "Command Injection" in t]
    assert len(cmdi) >= 2, f"expected >=2 cmdi fields: {cmdi}"
    for f in findings:
        if any(frag.lower() in f.title.lower() for frag in DEEP):
            assert f.confidence == "VERIFIED", (f.title, f.confidence)
            assert f.metadata.get("proof_attached") is True
            assert f.metadata["proof"]["observed_delta"]


def test_deep_audits_silent_on_hardened(srv):
    titles = [f.title for f in _scan(f"{srv}/hardened/graphql").findings]
    for frag in DEEP:
        assert not any(frag.lower() in t.lower() for t in titles), f"FP {frag}: {titles}"


def test_deep_audits_require_authorized(srv):
    before = _state("/vuln")["mutations"]
    titles = [f.title for f in _scan(f"{srv}/vuln/graphql", authorized=False).findings]
    for frag in DEEP[:6]:  # active probes only; GraphiQL/stack are read-only
        assert not any(frag.lower() in t.lower() for t in titles), f"ungated {frag}: {titles}"
    assert _state("/vuln")["mutations"] == before, "mutations ran without authorized"


def test_disposable_data_cleaned_up(srv):
    st = _state("/vuln")
    leftover = [n for n in st["notes"] if n["id"] != 1]
    assert leftover == [], f"scanner left disposable notes: {leftover}"
    nonempty = {k: v for k, v in st["files"].items() if v[0]}
    assert nonempty == {}, f"scanner left uploaded file content: {nonempty}"
