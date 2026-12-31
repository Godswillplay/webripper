"""Wave12 generic GraphQL gaps (own fixture, not DVGA): field duplication,
directive repetition, stack-trace disclosure, GraphiQL exposure,
introspection-driven generic BOLA + string-arg SQLi differential.
Hardened twin is the negative control for every new audit."""
import http.server, json, threading, urllib.parse
from app.models import RipReport, RipperSettings
from app.scanners.graphql import GraphQLScanner

NOTE = {"id": "1", "title": "alpha", "ownerEmail": "owner@example.local"}

def _type(name, kind="OBJECT", of=None):
    return {"name": name, "kind": kind, "ofType": of}

INTRO = {"data": {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": None, "subscriptionType": None,
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "searchNotes", "args": [{"name": "q", "type": _type("String", "SCALAR")}],
             "type": _type(None, "LIST", _type("Note"))},
            {"name": "note", "args": [{"name": "id", "type": _type("ID", "SCALAR")}],
             "type": _type("Note")},
            {"name": "publicInfo", "args": [], "type": _type("String", "SCALAR")},
        ]},
        {"name": "Note", "kind": "OBJECT", "fields": [
            {"name": "id", "args": [], "type": _type("ID", "SCALAR")},
            {"name": "title", "args": [], "type": _type("String", "SCALAR")},
            {"name": "ownerEmail", "args": [], "type": _type("String", "SCALAR")},
        ]},
        {"name": "String", "kind": "SCALAR", "fields": None},
        {"name": "ID", "kind": "SCALAR", "fields": None},
    ]}}}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, body, ct="application/json"):
        b = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    @property
    def hardened(self): return self.path.startswith("/hardened")
    def do_GET(self):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if qs.get("query"):
            return self._send(200, {"data": {"__typename": "Query"}})
        if self.hardened:
            return self._send(404, {"errors": [{"message": "not found"}]})
        return self._send(200, "<html><title>GraphiQL</title><div id='graphiql'>GraphiQL IDE</div></html>", "text/html")
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"null")
        if isinstance(body, list):
            if self.hardened: return self._send(400, {"errors": [{"message": "batching rejected"}]})
            return self._send(200, [{"data": {"__typename": "Query"}} for _ in body])
        q = (body or {}).get("query", "")
        if "__schema" in q: return self._send(200, INTRO)
        if "a0:" in q: return self._send(200, {"data": {f"a{i}": "Query" for i in range(20)}})
        # cost-abuse probes
        if q.count("__typename") > 5 and "@" not in q:
            if self.hardened: return self._send(400, {"errors": [{"message": "field duplication limit exceeded"}]})
            return self._send(200, {"data": {"__typename": "Query"}})
        if q.count("@include") > 3:
            if self.hardened: return self._send(400, {"errors": [{"message": "directive limit exceeded"}]})
            return self._send(200, {"data": {"__typename": "Query"}})
        if "webripperUnknownDirective" in q:
            if self.hardened: return self._send(400, {"errors": [{"message": "Unknown directive"}]})
            return self._send(500, {"errors": [{"message":
                "Traceback (most recent call last):\n  File \"/srv/app/resolvers.py\", line 42, in resolve\nsqlite3.OperationalError: boom"}]})
        if "searchNotes" in q:
            if "' AND '1'='2" in q: return self._send(200, {"data": {"searchNotes": []}})
            if "' AND '1'='1" in q:
                return self._send(200, {"data": {"searchNotes": [] if self.hardened else [NOTE]}})
            if q.count("'") % 2 == 1 and "q:" in q and "'" in q.split("q:", 1)[1]:
                if self.hardened: return self._send(200, {"data": {"searchNotes": []}})
                return self._send(200, {"errors": [{"message": "sqlite3.OperationalError: unrecognized token"}],
                                        "data": {"searchNotes": None}})
            note = {"id": "1", "title": "alpha"} if self.hardened else NOTE
            return self._send(200, {"data": {"searchNotes": [note]}})
        if "note" in q:
            if self.hardened:
                return self._send(401, {"errors": [{"message": "Unauthorized: authentication required"}], "data": None})
            return self._send(200, {"data": {"note": NOTE}})
        if "publicInfo" in q: return self._send(200, {"data": {"publicInfo": "hello"}})
        return self._send(200, {"data": {"__typename": "Query"}})

import pytest
@pytest.fixture(scope="module")
def srv():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=s.serve_forever, daemon=True); t.start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown(); s.server_close()

def _scan(url):
    return GraphQLScanner(RipReport(url=url), RipperSettings(url=url, timeout=5)).scan()

NEW_TITLES = ["Field Duplication", "Directive Repetition", "Stack Trace",
              "GraphiQL", "SQL Injection", "Broken Object-Level Authorization: note"]

def test_new_audits_fire_on_vulnerable(srv):
    titles = [f.title for f in _scan(f"{srv}/graphql").findings]
    for frag in NEW_TITLES:
        assert any(frag in t for t in titles), f"missing {frag}: {titles}"

def test_new_audits_silent_on_hardened(srv):
    titles = [f.title for f in _scan(f"{srv}/hardened/graphql").findings]
    for frag in NEW_TITLES:
        assert not any(frag in t for t in titles), f"FP {frag}: {titles}"

def test_new_findings_have_proof(srv):
    for f in _scan(f"{srv}/graphql").findings:
        if any(frag in f.title for frag in NEW_TITLES):
            assert f.confidence == "VERIFIED" and f.metadata.get("proof_attached") is True
            assert f.metadata["proof"]["observed_delta"]
