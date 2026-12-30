"""Wave-3 SAST whitebox lane: taint engine tests (local fixtures only)."""
import time

import pytest

from app.models import Severity
from app.sast_whitebox import (
    CHECK_DEFS, CHECK_IDS, SastWhiteboxScanner, analyze_sast,
    analyze_sast_paths,
)

MEDIUM_UP = {Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}


def ids(result):
    return [f.metadata["check_id"] for f in result.findings]


def medium_up(result):
    return [f for f in result.findings if f.severity in MEDIUM_UP]


def one(source, name="app.py"):
    return analyze_sast({name: source})


# ---------------------------------------------------------------- catalog
def test_catalog_shape():
    assert len(CHECK_IDS) == len(set(CHECK_IDS)) >= 15
    assert [row[0] for row in CHECK_DEFS] == list(CHECK_IDS)
    for cid, lane, title, severity, cwe, remediation in CHECK_DEFS:
        assert lane == "sast_whitebox"
        assert title and remediation
        assert severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        assert cwe.startswith("CWE-")
    cwes = {row[4] for row in CHECK_DEFS}
    # SQLi, XSS, command, path, SSRF, deser, XXE, SSTI, redirect, LDAP/NoSQL
    assert {"CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-918", "CWE-502",
            "CWE-611", "CWE-1336", "CWE-601", "CWE-90", "CWE-943"} <= cwes


# ------------------------------------------------------- Python AST flows
PY_VULN = '''
from flask import Flask, request, redirect, render_template_string
import os, pickle, requests, sqlite3, subprocess
from lxml import etree
app = Flask(__name__)

@app.route("/u")
def user():
    name = request.args.get("name")
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    sqlite3.connect("db").execute(q)
    return "<h1>" + name + "</h1>"

@app.route("/x")
def misc():
    data = request.get_data()
    pickle.loads(data)
    url = request.args["url"]
    requests.get(url)
    os.system("ping " + request.args.get("host"))
    path = request.args.get("file")
    open("/srv/files/" + path).read()
    return redirect(request.args.get("next"))

@app.route("/t")
def tmpl():
    return render_template_string(request.args.get("tpl"))

@app.route("/xml", methods=["POST"])
def xml():
    return etree.fromstring(request.data).tag

@app.route("/ldap")
def ldap_view(conn):
    filt = "(uid=" + request.args.get("uid") + ")"
    conn.search_s("dc=ex", 2, filt)
    return "ok"

@app.route("/mongo")
def mongo(coll):
    return str(coll.find_one({"$where": request.args.get("q")}))

@app.route("/cmd2")
def cmd2():
    subprocess.run("ls " + request.args.get("d"), shell=True)
    eval(request.args.get("code"))
    return "ok"
'''


def test_python_ast_taint_families():
    result = one(PY_VULN)
    got = set(ids(result))
    assert {
        "sast.sql_injection_taint", "sast.xss_taint",
        "sast.unsafe_deserialization_taint", "sast.ssrf_taint",
        "sast.command_injection_taint", "sast.path_traversal_taint",
        "sast.open_redirect_taint", "sast.template_injection_taint",
        "sast.xxe_taint", "sast.ldap_injection_taint",
        "sast.nosql_injection_taint", "sast.code_injection_taint",
    } <= got
    for f in result.findings:
        assert f.confidence == "POSSIBLE"  # static ceiling, never VERIFIED
        assert f.metadata["lane"] == "sast_whitebox"
        assert f.metadata["cwe"].startswith("CWE-")
        path = f.metadata["taint_path"]
        assert path[0]["role"] == "source"
        assert path[-1]["role"] == "sink"
        assert path[0]["line"] <= path[-1]["line"]
        assert f.line_number == path[-1]["line"]


def test_python_sql_taint_path_evidence_lines():
    src = ("from flask import request\n"
           "def v(cur):\n"
           "    name = request.args.get('n')\n"      # line 3 source
           "    q = f\"SELECT * FROM t WHERE n='{name}'\"\n"
           "    cur.execute(q)\n")                    # line 5 sink
    result = one(src)
    (f,) = [f for f in result.findings
            if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert f.metadata["source"]["line"] == 3
    assert f.metadata["sink"]["line"] == 5
    assert any(s["role"] == "propagator" for s in f.metadata["taint_path"])


PY_SAFE = '''
from flask import Flask, request, redirect, render_template, jsonify
import html, os, shlex, sqlite3, subprocess, yaml
from werkzeug.utils import secure_filename
app = Flask(__name__)
ALLOWED = {"a.txt", "b.txt"}

@app.route("/safe")
def safe():
    name = request.args.get("name")
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))  # bound
    cur.execute("SELECT * FROM users WHERE id = %s", (int(request.args.get("id")),))
    page = "<h1>" + html.escape(name) + "</h1>"
    subprocess.run(["ping", "-c", "1", "127.0.0.1"])            # no shell
    os.system("echo " + shlex.quote(name))
    fname = secure_filename(request.args.get("file"))
    open(os.path.join("/srv/files", fname)).read()
    chosen = request.args.get("doc")
    if chosen not in ALLOWED:
        return "no", 400
    open("/srv/files/" + chosen).read()
    cfg = yaml.safe_load(request.data)
    return render_template("page.html", name=name)

@app.route("/const")
def const():
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT * FROM users")
    return redirect("/home")
'''


def test_python_sanitized_and_constant_traps():
    result = one(PY_SAFE)
    assert medium_up(result) == [], ids(result)


def test_python_reassignment_kills_taint_and_branch_merge():
    src = ("from flask import request\n"
           "def v(cur):\n"
           "    x = request.args.get('x')\n"
           "    x = 'constant'\n"
           "    cur.execute('SELECT ' + x)\n"
           "    y = 'safe'\n"
           "    if request.args.get('flag'):\n"
           "        y = request.args.get('y')\n"
           "    cur.execute('SELECT ' + y)\n")
    result = one(src)
    sql = [f for f in result.findings
           if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert len(sql) == 1 and sql[0].line_number == 9


def test_python_interprocedural_within_file():
    src = ("from flask import request\n"
           "def run_query(cur, name):\n"
           "    cur.execute(\"SELECT * FROM t WHERE n='\" + name + \"'\")\n"
           "def wrap(value):\n"
           "    return '[' + value + ']'\n"
           "def view(cur):\n"
           "    run_query(cur, request.args.get('n'))\n"
           "    cur.execute('SELECT ' + wrap(request.args.get('m')))\n"
           "    run_query(cur, 'constant')\n")
    result = one(src)
    sql = [f for f in result.findings
           if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert len(sql) == 2
    assert any(s["role"] == "call" for f in sql
               for s in f.metadata["taint_path"])


def test_python_cross_file_import_following(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "def run_query(cur, name):\n"
        "    cur.execute(\"SELECT * FROM t WHERE n='\" + name + \"'\")\n")
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "from helpers import run_query\n"
        "def view(cur):\n"
        "    run_query(cur, request.args.get('n'))\n")
    result = analyze_sast_paths([str(tmp_path)])
    sql = [f for f in result.findings
           if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert len(sql) == 1
    assert sql[0].file_path.endswith("helpers.py")
    assert sql[0].metadata["source"]["file"].endswith("views.py")


def test_django_and_route_param_sources():
    src = ("from django.http import HttpResponse\n"
           "def search(request, cur):\n"
           "    q = request.GET.get('q')\n"
           "    cur.execute(\"SELECT * FROM t WHERE q='\" + q + \"'\")\n"
           "    return HttpResponse(q)\n")
    got = set(ids(one(src)))
    assert {"sast.sql_injection_taint", "sast.xss_taint"} <= got


# ------------------------------------------------------------- JS / Express
JS_VULN = """
const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const app = express();
app.get('/u', (req, res) => {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = '" + name + "'");
  res.send("<h1>" + name + "</h1>");
  exec("ping " + req.query.host);
  fs.readFile("/srv/" + req.query.file, () => {});
  fetch(req.query.url);
  res.redirect(req.query.next);
  const tpl = req.query.tpl;
  nunjucks.renderString(tpl, {});
});
function show(el, req) {
  el.innerHTML = req.query.html;
}
"""

JS_SAFE = """
const express = require('express');
const { execFile } = require('child_process');
const app = express();
const ALLOWED = ['a.txt', 'b.txt'];
app.get('/safe', (req, res) => {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = ?", [name]);
  res.json({ name });
  execFile("ping", ["-c", "1", "127.0.0.1"]);
  const doc = req.query.doc;
  if (!ALLOWED.includes(doc)) { return res.status(400).end(); }
  fs.readFile("/srv/" + doc, () => {});
  const id = parseInt(req.query.id, 10);
  db.query("SELECT * FROM t WHERE id = " + id);
});
function show(el, req) {
  el.textContent = req.query.html;
}
"""


def test_js_express_taint_families():
    result = one(JS_VULN, "app.js")
    got = set(ids(result))
    assert {"sast.sql_injection_taint", "sast.xss_taint",
            "sast.command_injection_taint", "sast.path_traversal_taint",
            "sast.ssrf_taint", "sast.open_redirect_taint",
            "sast.template_injection_taint", "sast.dom_xss_taint"} <= got
    assert all(f.confidence == "POSSIBLE" for f in result.findings)


def test_js_sanitized_traps():
    result = one(JS_SAFE, "app.js")
    assert medium_up(result) == [], ids(result)


def test_js_interprocedural_and_destructuring():
    src = """
function runQuery(name) {
  db.query("SELECT * FROM t WHERE n = '" + name + "'");
}
app.get('/u', (req, res) => {
  const { name } = req.query;
  runQuery(name);
  runQuery('constant');
});
"""
    result = one(src, "app.js")
    sql = [f for f in result.findings
           if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert len(sql) == 1


# --------------------------------------------------------------------- Go
GO_VULN = """
package main
import ("database/sql"; "fmt"; "net/http"; "os"; "os/exec")
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    db.Query("SELECT * FROM users WHERE name = '" + name + "'")
    fmt.Fprintf(w, "<h1>"+name+"</h1>")
    exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run()
    data, _ := os.ReadFile("/srv/" + r.FormValue("file"))
    _ = data
    http.Get(r.FormValue("url"))
    http.Redirect(w, r, r.FormValue("next"), 302)
}
"""

GO_SAFE = """
package main
import ("fmt"; "net/http"; "os/exec"; "path/filepath"; "strconv")
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    db.Query("SELECT * FROM users WHERE name = ?", name)
    id, _ := strconv.Atoi(r.URL.Query().Get("id"))
    db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %d", id))
    exec.Command("ping", "-c", "1", "127.0.0.1").Run()
    base := filepath.Base(r.FormValue("file"))
    os.ReadFile("/srv/" + base)
    fmt.Fprintf(w, "hello")
}
"""


def test_go_taint_families():
    got = set(ids(one(GO_VULN, "main.go")))
    assert {"sast.sql_injection_taint", "sast.xss_taint",
            "sast.command_injection_taint", "sast.path_traversal_taint",
            "sast.ssrf_taint", "sast.open_redirect_taint"} <= got


def test_go_sanitized_traps():
    result = one(GO_SAFE, "main.go")
    assert medium_up(result) == [], ids(result)


# ------------------------------------------------------------------- Java
JAVA_VULN = """
import javax.servlet.http.*;
public class C {
  public void doGet(HttpServletRequest request, HttpServletResponse response)
      throws Exception {
    String name = request.getParameter("name");
    stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    response.getWriter().println("<h1>" + name + "</h1>");
    Runtime.getRuntime().exec("ping " + request.getParameter("host"));
    new java.io.FileInputStream("/srv/" + request.getParameter("file"));
    response.sendRedirect(request.getParameter("next"));
    ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
    Object o = ois.readObject();
  }
}
class Api {
  @GetMapping("/item")
  public String item(@RequestParam String q) {
    jdbcTemplate.query("SELECT * FROM t WHERE q = '" + q + "'", rs -> null);
    return "ok";
  }
}
"""

JAVA_SAFE = """
public class C {
  public void doGet(HttpServletRequest request) throws Exception {
    String name = request.getParameter("name");
    PreparedStatement ps = conn.prepareStatement(
        "SELECT * FROM users WHERE name = ?");
    ps.setString(1, name);
    ps.executeQuery();
    int id = Integer.parseInt(request.getParameter("id"));
    stmt.executeQuery("SELECT * FROM t WHERE id = " + id);
    String esc = StringEscapeUtils.escapeHtml4(name);
    response.getWriter().println(esc);
  }
}
"""


def test_java_spring_taint_families():
    got = set(ids(one(JAVA_VULN, "C.java")))
    assert {"sast.sql_injection_taint", "sast.xss_taint",
            "sast.command_injection_taint", "sast.path_traversal_taint",
            "sast.open_redirect_taint",
            "sast.unsafe_deserialization_taint"} <= got


def test_java_sanitized_traps():
    result = one(JAVA_SAFE, "C.java")
    assert medium_up(result) == [], ids(result)


# -------------------------------------------------------------------- PHP
PHP_VULN = """<?php
$name = $_GET['name'];
mysqli_query($conn, "SELECT * FROM users WHERE name = '$name'");
echo "<h1>" . $name . "</h1>";
shell_exec("ping " . $_GET['host']);
readfile("/srv/" . $_GET['file']);
$data = file_get_contents($_GET['url']);
$obj = unserialize($_COOKIE['data']);
header("Location: " . $_GET['next']);
include $_GET['page'];
$xml = simplexml_load_string($_POST['xml']);
"""

PHP_SAFE = """<?php
$name = $_GET['name'];
$stmt = $pdo->prepare("SELECT * FROM users WHERE name = ?");
$stmt->execute([$name]);
echo htmlspecialchars($name);
$id = intval($_GET['id']);
mysqli_query($conn, "SELECT * FROM t WHERE id = $id");
readfile("/srv/" . basename($_GET['file']));
$cfg = json_decode($_POST['cfg'], true);
"""


def test_php_taint_families():
    got = set(ids(one(PHP_VULN, "index.php")))
    assert {"sast.sql_injection_taint", "sast.xss_taint",
            "sast.command_injection_taint", "sast.path_traversal_taint",
            "sast.ssrf_taint", "sast.unsafe_deserialization_taint",
            "sast.open_redirect_taint", "sast.file_inclusion_taint",
            "sast.xxe_taint"} <= got


def test_php_sanitized_traps():
    result = one(PHP_SAFE, "index.php")
    assert medium_up(result) == [], ids(result)


# ------------------------------------------------- clean control / secrets
CLEAN = {
    "clean.py": (
        "import os, sqlite3\n"
        "def health():\n"
        "    cur = sqlite3.connect('db').cursor()\n"
        "    cur.execute('SELECT 1')\n"
        "    return {'ok': True, 'env': os.environ.get('APP_ENV', 'dev')}\n"),
    "clean.js": (
        "app.get('/health', (req, res) => { res.json({ ok: true }); });\n"),
    "clean.go": (
        "package main\nfunc main() { println(\"hi\") }\n"),
}


def test_clean_control_zero_findings():
    result = analyze_sast(CLEAN)
    assert result.findings == [], ids(result)


def test_hardcoded_secret_handoff_redacted():
    secret = "sk-live-9f8e7d6c5b4a3210fedcba"
    src = f'API_KEY = "{secret}"\npassword = os.environ.get("PW")\n'
    result = one("import os\n" + src)
    hits = [f for f in result.findings
            if f.metadata["check_id"] == "sast.hardcoded_secret_handoff"]
    assert len(hits) == 1
    assert hits[0].severity in {Severity.INFO, Severity.LOW}
    blob = str(result.to_dict())
    assert secret not in blob
    assert "secrets" in result.summary["secrets_handoff"].lower()


def test_secret_value_in_sink_evidence_redacted():
    src = ("from flask import request\n"
           "def v(cur):\n"
           "    token = 'supersecretvalue123456'\n"
           "    cur.execute('SELECT ' + request.args.get('x') + token)\n")
    result = one(src)
    assert "supersecretvalue123456" not in str(result.to_dict())


# ------------------------------------------------------- bounds / malformed
def test_malformed_source_no_crash():
    junk = {
        "bad.py": "def broken(:\n  x = request.args[\n\x00\x01 ((((",
        "bad.js": "app.get('/x', (req,res) => { const x = req.query.;;; {{{",
        "bad.go": "func {{{ r.URL.Query().Get(",
        "bad.java": "class { String x = request.getParameter(;;;",
        "bad.php": "<?php $x = $_GET[; echo ((((",
        "empty.py": "",
        "binary.py": "\x00" * 100,
    }
    result = analyze_sast(junk)  # must not raise / hang
    assert result.summary["files"] >= 1
    assert all(f.confidence == "POSSIBLE" for f in result.findings)


def test_perf_and_size_bounds():
    big = "\n".join(
        f"x{i} = request.args.get('q{i}')\n"
        f"cur.execute('SELECT ' + x{i})" for i in range(4000))
    start = time.time()
    result = one("from flask import request\n" + big)
    assert time.time() - start < 20
    assert len(result.findings) <= 1000
    huge_line = "x = '" + "A" * 2_000_000 + "'\n"
    result2 = one(huge_line)
    assert result2.findings == []


def test_analyze_input_shapes_and_paths(tmp_path):
    (tmp_path / "a.py").write_text(
        "from flask import request\n"
        "def v(cur):\n"
        "    cur.execute('SELECT ' + request.args.get('x'))\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "evil.py").write_text(
        "from flask import request\n"
        "def v(cur):\n"
        "    cur.execute('SELECT ' + request.args.get('x'))\n")
    by_dir = analyze_sast_paths([str(tmp_path)])
    assert len(by_dir.findings) == 1  # vendored dir skipped
    by_list = analyze_sast([{"path": "b.py", "content":
                              "import os\nos.system(input())\n"}])
    assert "sast.command_injection_taint" in ids(by_list)
    missing = analyze_sast_paths([str(tmp_path / "nope")])
    assert missing.errors and missing.findings == []


def test_scanner_wrapper():
    class Settings:
        sast_paths = []
        whitebox_source_dir = ""
    disabled = SastWhiteboxScanner(None, Settings()).scan()
    assert disabled.scanner_name == "sast_whitebox"
    assert disabled.metadata["enabled"] is False
    assert disabled.findings == []


def test_scanner_uses_whitebox_source_dir(tmp_path):
    (tmp_path / "a.py").write_text(
        "from flask import request\n"
        "def v(cur):\n"
        "    cur.execute('SELECT ' + request.args.get('x'))\n")

    class Settings:
        whitebox_source_dir = str(tmp_path)
    result = SastWhiteboxScanner(None, Settings()).scan()
    assert result.scanner_name == "sast_whitebox"
    assert result.metadata["enabled"] is True
    assert result.metadata["summary"]["checks_total"] == len(CHECK_IDS)
    assert result.findings
    assert all(f.metadata["check_id"] in CHECK_IDS for f in result.findings)



# ------------------------------------------------------- extra families
def test_xpath_header_and_route_param_sources():
    src = ("from flask import Flask, request\n"
           "app = Flask(__name__)\n"
           "@app.route('/u/<name>')\n"
           "def v(name, cur, tree, response):\n"
           "    tree.xpath(request.args.get('q'))\n"
           "    response.headers['X-Name'] = request.args.get('n')\n"
           "    cur.execute('SELECT ' + name)\n")
    got = set(ids(one(src)))
    assert {"sast.xpath_injection_taint", "sast.header_injection_taint",
            "sast.sql_injection_taint"} <= got


def test_xxe_and_dom_sanitizer_traps():
    safe_xml = ("import defusedxml.ElementTree as ET\n"
                "from flask import request\n"
                "def v():\n"
                "    return ET.fromstring(request.data).tag\n")
    assert medium_up(one(safe_xml)) == []
    safe_dom = "function s(el, req) { el.innerHTML = " \
               "DOMPurify.sanitize(req.query.h); }"
    assert medium_up(one(safe_dom, "a.js")) == []


def test_typescript_and_gin_and_js_cross_file():
    ts = ("app.get('/u', (req: any, res: any) => { "
          "const n: string = req.query.name; db.query('SELECT ' + n); });")
    assert "sast.sql_injection_taint" in ids(one(ts, "a.ts"))
    gin = ('package main\nfunc h(c *gin.Context) { '
           'db.Query("SELECT " + c.Query("q")) }')
    assert "sast.sql_injection_taint" in ids(one(gin, "main.go"))
    cross = analyze_sast({
        "helper.js": "function runQuery(name) { db.query('SELECT ' + name); }",
        "app.js": "const { runQuery } = require('./helper');\n"
                  "app.get('/u', (req, res) => { "
                  "runQuery(req.query.name); });",
    })
    sql = [f for f in cross.findings
           if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert len(sql) == 1 and sql[0].file_path == "helper.js"


def test_python_chain_depth_and_positive_guard():
    chain = ("from flask import request\n"
             "def inner(cur, x):\n    cur.execute('SELECT ' + x)\n"
             "def mid(cur, y):\n    inner(cur, y)\n"
             "def outer(cur, z):\n    mid(cur, z)\n"
             "def view(cur):\n"
             "    outer(cur, request.args.get('q'))\n")
    sql = [f for f in one(chain).findings
           if f.metadata["check_id"] == "sast.sql_injection_taint"]
    assert len(sql) == 1
    assert sum(1 for s in sql[0].metadata["taint_path"]
               if s["role"] == "call") >= 2
    guarded = ("from flask import request\n"
               "ALLOWED = {'a', 'b'}\n"
               "OPTIONS = {'a': 'SELECT 1', 'b': 'SELECT 2'}\n"
               "def v(cur):\n"
               "    x = request.args.get('x')\n"
               "    if x in ALLOWED:\n"
               "        cur.execute('SELECT ' + x)\n"
               "    cur.execute(OPTIONS[request.args.get('k')])\n")
    assert medium_up(one(guarded)) == []


def test_secret_placeholder_and_php_xpath_not_sql():
    assert one("API_KEY = 'your-api-key-here'\n"
               "password = 'changeme123'\n").findings == []
    php = "<?php\n$xp = new DOMXPath($doc);\n$xp->query($_GET['q']);\n"
    got = ids(one(php, "a.php"))
    assert got == ["sast.xpath_injection_taint"]
