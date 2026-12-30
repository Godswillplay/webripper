"""Wave 7 lane 1: GT lift for mobile/osint/email/sast (14 -> >=45 each).

The planted bundles live in tests/groundtruth_specialists.py; this
module pins the additive detector fixes those bundles exposed, with
trap shapes that must stay clean.  Local synthetic fixtures only;
observed tier, never VERIFIED, secrets redacted.
"""
from __future__ import annotations


def _sast_ids(files):
    from app.sast_whitebox import analyze_sast
    return {f.metadata.get("check_id")
            for f in analyze_sast(files).findings}


def test_gt_counts_lifted_to_at_least_40():
    from tests.groundtruth_specialists import PLANTED, TRAPS
    for module in ("mobile", "osint_defense", "email_security",
                   "sast_whitebox"):
        planted = sum(len(c.expected) for c in PLANTED
                      if c.module == module)
        assert planted >= 40, (module, planted)
        assert sum(1 for c in TRAPS if c.module == module) >= 3, module


# ------------------------------------------------------------------ SAST
def test_sast_js_ldap_and_libxml_xxe():
    ids = _sast_ids({"a.js": """
app.post('/x', (req, res) => {
  ldapClient.search("dc=ex",
      {filter: "(uid=" + req.query.uid + ")"}, cb);
  libxmljs.parseXml(req.body);
});
"""})
    assert "sast.ldap_injection_taint" in ids
    assert "sast.xxe_taint" in ids
    # numeric-cast filter value is a trap
    ids = _sast_ids({"a.js": """
app.get('/x', (req, res) => {
  const id = parseInt(req.query.id, 10);
  ldapClient.search("dc=ex", {filter: "(uid=" + id + ")"}, cb);
});
"""})
    assert "sast.ldap_injection_taint" not in ids


def test_sast_go_template_parse_vs_url_parse():
    ids = _sast_ids({"m.go": """
package main
func h(w http.ResponseWriter, r *http.Request) {
  q := r.FormValue("q")
  t := template.Must(template.New("x").Parse(q))
  _ = t
}
"""})
    assert "sast.template_injection_taint" in ids
    ids = _sast_ids({"m.go": """
package main
func h(w http.ResponseWriter, r *http.Request) {
  u, _ := url.Parse(r.FormValue("u"))
  t, _ := time.Parse("2006-01-02", r.FormValue("d"))
  _ = u; _ = t
}
"""})
    assert "sast.template_injection_taint" not in ids


def test_sast_java_engine_velocity_mongo_dotted_url():
    ids = _sast_ids({"C.java": """
public class C {
  void h(HttpServletRequest request) throws Exception {
    String q = request.getParameter("q");
    engine.eval(q);
    velocity.evaluate(ctx, writer, "t", q);
    mongoCollection.find(new Document("$where", q));
    new java.net.URL(q).openStream();
  }
}
"""})
    assert {"sast.code_injection_taint",
            "sast.template_injection_taint",
            "sast.nosql_injection_taint",
            "sast.ssrf_taint"} <= ids
    # equality filter + constant eval/URL are traps
    ids = _sast_ids({"C.java": """
public class C {
  void h(HttpServletRequest request) throws Exception {
    String q = request.getParameter("q");
    mongoCollection.find(new Document("name", q));
    engine.eval("1 + 1");
    new java.net.URL("https://example.com/feed");
  }
}
"""})
    assert not ({"sast.code_injection_taint",
                 "sast.nosql_injection_taint",
                 "sast.ssrf_taint"} & ids)


def test_sast_php_xpath_and_arrow_nosql():
    ids = _sast_ids({"i.php": """<?php
$q = $_GET['q'];
$xml->xpath("//user[@name='" . $q . "']");
$coll->findOne(array('$where' => $q));
"""})
    assert "sast.xpath_injection_taint" in ids
    assert "sast.nosql_injection_taint" in ids
    # PHP $variable is not a Mongo operator: equality filter is a trap
    ids = _sast_ids({"i.php": """<?php
$q = $_GET['q'];
$coll->findOne(array('name' => $q));
"""})
    assert "sast.nosql_injection_taint" not in ids


# ---------------------------------------------------------------- mobile
def _mobile_titles(tmp_path, name, text):
    from app.mobile import analyze_mobile_artifact
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [f.title for f in analyze_mobile_artifact(str(tmp_path)).findings]


def test_mobile_empty_trust_manager_and_hostname_verifier(tmp_path):
    titles = _mobile_titles(tmp_path, "Tls.java", """
public class Tls {
  X509TrustManager tm = new X509TrustManager() {
    public void checkServerTrusted(X509Certificate[] c, String a) {}
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0]; }
  };
  HostnameVerifier hv = (hostname, session) -> true;
}
""")
    assert any("trust manager" in t.lower() for t in titles)
    assert any("hostname verification disabled" in t.lower()
               for t in titles)


def test_mobile_delegating_trust_manager_trap(tmp_path):
    titles = _mobile_titles(tmp_path, "Tls.java", """
public class Tls {
  X509TrustManager tm = new X509TrustManager() {
    public void checkServerTrusted(X509Certificate[] c, String a)
        throws CertificateException {
      delegate.checkServerTrusted(c, a);
    }
    public X509Certificate[] getAcceptedIssuers() {
      return delegate.getAcceptedIssuers(); }
  };
  HostnameVerifier hv = (hostname, session) ->
      hostname.equals("api.example.com");
}
""")
    assert not any("trust manager" in t.lower() for t in titles)
    assert not any("hostname verification disabled" in t.lower()
                   for t in titles)


def test_mobile_verified_applink_activity_not_flagged(tmp_path):
    titles = _mobile_titles(tmp_path, "AndroidManifest.xml", """\
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.w7">
 <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
 <application android:debuggable="false" android:allowBackup="false"
     android:usesCleartextTraffic="false">
  <activity android:name=".Link" android:exported="true">
    <intent-filter android:autoVerify="true">
      <action android:name="android.intent.action.VIEW"/>
      <category android:name="android.intent.category.BROWSABLE"/>
      <category android:name="android.intent.category.DEFAULT"/>
      <data android:scheme="https" android:host="example.com"
            android:pathPrefix="/app"/>
    </intent-filter>
  </activity>
  <service android:name=".Sync" android:exported="true"/>
 </application>
</manifest>""")
    assert not any("Exported activity" in t for t in titles)
    # unguarded exported service still flagged
    assert any("Exported service" in t for t in titles)


# ----------------------------------------------------------------- osint
def test_osint_dmarc_pct_out_of_range():
    from app.osint_defense import analyze_email_auth
    findings, _ = analyze_email_auth({
        "domain": "corp.example",
        "records": [{"name": "_dmarc.corp.example", "type": "TXT",
                     "value": "v=DMARC1; p=reject; pct=250; "
                              "rua=mailto:r@corp.example"}]})
    assert "dmarc-invalid-pct" in {f.metadata.get("kind")
                                   for f in findings}
    findings, _ = analyze_email_auth({
        "domain": "corp.example",
        "records": [{"name": "_dmarc.corp.example", "type": "TXT",
                     "value": "v=DMARC1; p=reject; pct=100; "
                              "rua=mailto:r@corp.example"}]})
    assert "dmarc-invalid-pct" not in {f.metadata.get("kind")
                                       for f in findings}


# ----------------------------------------------------------------- email
def test_email_structured_banner_cleartext_everyone():
    from app.email_security import analyze_email_security
    result = analyze_email_security({
        "mail_server": {
            "banner": "220 mail.corp.example ESMTP Postfix 3.5.9",
            "imap_cleartext": True},
        "chat": {"everyone_mention": True,
                 "messages": [{"channel": "general",
                               "text": "deploy password is "
                                       "hunter2FAKE ok"}]}})
    kinds = {f.metadata.get("kind") for f in result.findings}
    assert "mail-banner-version-disclosure" in kinds
    assert "mail-cleartext-mailbox-protocol" in kinds
    assert "chat-everyone-mention" in kinds
    assert "chat-sensitive-data-in-messages" in kinds
    assert "hunter2FAKE" not in str(
        [f.evidence + f.description for f in result.findings])


def test_email_structured_false_values_are_traps():
    from app.email_security import analyze_email_security
    result = analyze_email_security({
        "mail_server": {
            "banner": "220 mail.corp.example ESMTP ready",
            "imap_cleartext": False},
        "chat": {"everyone_mention": False,
                 "messages": [{"channel": "general",
                               "text": "password is required and "
                                       "password is expired"}]}})
    kinds = {f.metadata.get("kind") for f in result.findings}
    assert not ({"mail-banner-version-disclosure",
                 "mail-cleartext-mailbox-protocol",
                 "chat-everyone-mention",
                 "chat-sensitive-data-in-messages"} & kinds)
