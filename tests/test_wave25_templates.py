"""Wave 25: clean-room template additions from refreshed intel classes.

Local fixtures only. Every new template is executed three ways: against
a positive fixture serving its probe path (must grade VERIFIED via the
negative control), against a catch-all soft-404 host serving the same
body everywhere (must not grade VERIFIED), and against a plain-404 host
(must produce no finding). Templates are original WebRipper wording and
matchers; intel supplied only the class mix (WordPress, panels, unauth
devops/AI surfaces, exposure, KEV fingerprints).
"""

from __future__ import annotations

import http.server
import socketserver
import threading

from app.models import RipperSettings
from app.templates import TemplateRunner, load_builtin_corpus

# template id -> (probe path, positive fixture body)
FIXTURES = {'wr-cve-ivanti-connect-secure': ('/dana-na/auth/url_default/welcome.cgi', '<html>Ivanti Connect Secure 9.1R18.2 sign in</html>'), 'wr-cve-fortinet-sslvpn': ('/remote/login', '<html>FortiGate SSL VPN 7.4.2 login</html>'), 'wr-cve-panos-globalprotect': ('/global-protect/login.esp', '<html>GlobalProtect Portal PAN-OS 11.1.2</html>'), 'wr-cve-moveit-transfer': ('/human.aspx', '<html>MOVEit Transfer 2022.1.3 sign on</html>'), 'wr-cve-goanywhere-mft': ('/GoAnywhere/', '<html>GoAnywhere MFT 7.1.1</html>'), 'wr-cve-teamcity': ('/login.html', '<html>Log in to TeamCity 2023.11.3</html>'), 'wr-cve-screenconnect': ('/Host', '<html>ScreenConnect 23.9.7 Host</html>'), 'wr-cve-crushftp': ('/WebInterface/', '<html>CrushFTP 10.6.0 WebInterface</html>'), 'wr-cve-ofbiz': ('/webtools/control/main', '<html>Apache OFBiz 18.12.09 webtools</html>'), 'wr-cve-papercut': ('/app', '<html>PaperCut NG 22.0.5 log in</html>'), 'wr-cve-vcenter': ('/ui/', '<html>VMware vSphere Client vCenter 8.0U2c</html>'), 'wr-cve-glpi': ('/', '<html>GLPI 9.5.1 - Authentication</html>'), 'wr-cve-servicenow': ('/login.do', '<html>ServiceNow login</html>'), 'wr-exposed-wordpress-debug-log': ('/wp-content/debug.log', '[01-Jan-2026] PHP Warning: fixture in /var/www/wp-content/plugins/x.php on line 1'), 'wr-api-wordpress-users': ('/wp-json/wp/v2/users', '[{"id":1,"name":"admin","slug":"admin"}]'), 'wr-api-wordpress-rest-root': ('/wp-json/', '{"namespaces":["wp/v2"],"routes":{"/wp/v2/posts":{}}}'), 'wr-misconfig-wordpress-xmlrpc': ('/xmlrpc.php', 'XML-RPC server accepts POST requests only.'), 'wr-exposed-wordpress-install': ('/wp-admin/install.php', '<html>WordPress install wizard</html>'), 'wr-exposed-gitlab-ci': ('/.gitlab-ci.yml', 'stages:\n  - build\nscript: make release\n'), 'wr-exposed-jenkinsfile': ('/Jenkinsfile', 'pipeline { agent any; stages { } }'), 'wr-exposed-spring-application-properties': ('/application.properties', 'server.port=8080\nspring.datasource.url=jdbc:fixture\n'), 'wr-exposed-gcp-service-account': ('/service-account.json', '{"type":"service_account","private_key":"FIXTURE","client_email":"a@b.invalid"}'), 'wr-exposed-web-inf-web-xml': ('/WEB-INF/web.xml', '<web-app><servlet-name>fixture</servlet-name></web-app>'), 'wr-exposed-bash-history': ('/.bash_history', 'ssh deploy@fixture.invalid\nsudo systemctl restart app\n'), 'wr-admin-kibana-status': ('/api/status', '{"name":"kibana-fixture","version":{"number":"8.0.0"},"status":{"overall":{"level":"available"}}}'), 'wr-admin-elasticsearch-root': ('/', '{"name":"node-1","cluster_name":"fixture","tagline":"You Know, for Search"}'), 'wr-admin-sonarqube-status': ('/api/system/status', '{"id":"fixture","version":"10.0","status":"UP"}'), 'wr-cloud-harbor-systeminfo': ('/api/v2.0/systeminfo', '{"harbor_version":"v2.10.0","auth_mode":"db_auth"}'), 'wr-admin-gitea-version': ('/api/v1/version', '{"version":"1.22.0"}'), 'wr-admin-ollama-tags': ('/api/tags', '{"models":[{"name":"fixture:latest"}]}'), 'wr-admin-jupyter-api': ('/api', '{"version":"2.14.0"}'), 'wr-admin-metabase-properties': ('/api/session/properties', '{"version":{"tag":"v0.50.0"},"setup-token":null,"metabase":true}'), 'wr-cloud-nomad-leader': ('/v1/status/leader', '"10.0.0.5:4647"'), 'wr-admin-alertmanager-status': ('/api/v2/status', '{"cluster":{"status":"ready"},"versionInfo":{"version":"0.27.0"}}'), 'wr-admin-strapi-admin': ('/admin/', '<html>Strapi Admin</html>'), 'wr-auth-keycloak-realm-discovery': ('/realms/master/.well-known/openid-configuration', '{"issuer":"https://idp.invalid/realms/master","authorization_endpoint":"https://idp.invalid/auth"}'), 'wr-api-hasura-console': ('/console', '<html>Hasura Console</html>'), 'wr-admin-traefik-dashboard': ('/dashboard/', '<html>Traefik Dashboard</html>')}


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _run(template, handler_cls):
    server = _Server(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        return TemplateRunner(
            settings=RipperSettings(url=base), max_requests=20,
        ).run([template], target_url=base)
    finally:
        server.shutdown()
        server.server_close()


def _handler(mode, path, body):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if mode == "positive" and self.path == path:
                payload, status = body.encode(), 200
            elif mode == "catchall":
                payload, status = body.encode(), 200
            else:
                payload, status = b"not here", 404
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return Handler


def test_wave25_templates_present_and_kev_tagged():
    templates, skips = load_builtin_corpus()
    assert skips == []
    assert len(templates) == 192, len(templates)
    by_id = {t.id: t for t in templates}
    assert set(FIXTURES) <= set(by_id)
    assert len(FIXTURES) == 38
    for tid in FIXTURES:
        t = by_id[tid]
        assert t.info.cwe_ids, tid
        for req in t.requests:
            assert req.negative_control is not None, tid
    kev = [t for t in templates if "kev" in t.info.tags]
    assert len(kev) >= 20, len(kev)
    for tid in FIXTURES:
        if tid.startswith("wr-cve-"):
            assert by_id[tid].info.cve_ids, tid
            assert "kev" in by_id[tid].info.tags, tid


def test_wave25_templates_execute_positive_and_negative():
    templates, _ = load_builtin_corpus()
    by_id = {t.id: t for t in templates}
    for tid, (path, body) in sorted(FIXTURES.items()):
        template = by_id[tid]
        report = _run(template, _handler("positive", path, body))
        assert report.findings, tid
        if tid == "wr-cve-servicenow":
            # Wave 27: named-release scheme is unobservable from the
            # sign-in surface, so the fingerprint caps at POSSIBLE
            # even with a passing negative control.
            assert all(f.confidence == "POSSIBLE"
                       for f in report.findings), tid
            assert all(f.metadata.get("version_status") == "unobservable"
                       for f in report.findings), tid
        else:
            assert any(f.confidence == "VERIFIED"
                       for f in report.findings), (
                tid, [(f.title, f.confidence) for f in report.findings])

        report = _run(template, _handler("catchall", path, body))
        assert all(f.confidence != "VERIFIED" for f in report.findings), tid

        report = _run(template, _handler("missing", path, body))
        assert report.findings == [], (
            tid, [(f.title, f.confidence) for f in report.findings])
