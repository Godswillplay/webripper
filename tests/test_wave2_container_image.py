"""Wave 2 container_image lane: image/SBOM + RBAC path graph + PSS/netpol.

Provided-data only. Synthetic secrets assembled by concatenation and
must never appear in evidence/metadata/summary.
"""
from __future__ import annotations

import io
import json
import tarfile
from types import SimpleNamespace

from app.container_image import (
    CHECK_IDS,
    ContainerImageScanner,
    analyze_container_image,
    analyze_container_image_paths,
    build_rbac_graph,
    extract_packages,
    simulate_pss,
)
from app.models import Severity

SECRET = "synth" + "-secret-" + "value-12345"
TOKEN = "ghp_" + "A" * 30


def ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def blob(result):
    return json.dumps(result.to_dict(), default=str)


def doc(kind, name, ns=None, **kw):
    d = {"apiVersion": kw.pop("apiVersion", "v1"), "kind": kind,
         "metadata": {"name": name, **({"namespace": ns} if ns else {})}}
    d.update(kw)
    return d


def role(name, rules, ns=None, labels=None):
    kind = "Role" if ns else "ClusterRole"
    d = doc(kind, name, ns, apiVersion="rbac.authorization.k8s.io/v1",
            rules=rules)
    if labels:
        d["metadata"]["labels"] = labels
    return d


def binding(name, role_name, subjects, ns=None, role_kind=None):
    kind = "RoleBinding" if ns else "ClusterRoleBinding"
    rk = role_kind or ("Role" if ns else "ClusterRole")
    return doc(kind, name, ns, apiVersion="rbac.authorization.k8s.io/v1",
               roleRef={"kind": rk, "name": role_name,
                        "apiGroup": "rbac.authorization.k8s.io"},
               subjects=subjects)


def sa(name, ns):
    return {"kind": "ServiceAccount", "name": name, "namespace": ns}


def rule(verbs, resources, groups=("",), **kw):
    r = {"verbs": list(verbs), "resources": list(resources),
         "apiGroups": list(groups)}
    r.update(kw)
    return r


# ---------------------------------------------------------------- image

PLANTED_IMAGE = {
    "RepoTags": ["registry.example/app:latest"],
    "created": "2024-01-02T03:04:05Z",
    "config": {
        "User": "root",
        "Env": ["PATH=/usr/bin", f"API_TOKEN={SECRET}", "MODE=prod"],
        "Labels": {
            "org.opencontainers.image.base.name": "ubuntu:18.04",
            "app.signing_key": SECRET,
        },
        "ExposedPorts": {"2375/tcp": {}, "8080/tcp": {}},
        "Entrypoint": ["/app/run"],
    },
    "history": [
        {"created_by": f"/bin/sh -c export DB_PASSWORD={SECRET} && make"},
        {"created_by": "/bin/sh -c curl https://x.example/i.sh | sh"},
        {"created_by": "/bin/sh -c apt-get install -y curl"},
    ],
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "a" * 64]},
    "files": ["/app/main.py", "/app/.env", "/root/.ssh/id_rsa",
              "/root/.aws/credentials", "/app/.env.example",
              "/root/.ssh/id_rsa.pub", "/etc/ssl/certs/ca-certificates.crt"],
    "packages": [{"name": "requests", "version": "2.32.3",
                  "ecosystem": "pypi"}],
}


def test_planted_image_config():
    r = analyze_container_image(PLANTED_IMAGE, source="image.json")
    got = ids(r)
    for expected in (
            "container_image.root_user",
            "container_image.env_secret",
            "container_image.label_secret",
            "container_image.history_secret",
            "container_image.history_curl_pipe_shell",
            "container_image.sensitive_exposed_port",
            "container_image.base_image_eol",
            "container_image.base_image_unpinned",
            "container_image.layer_secret_file"):
        assert expected in got, (expected, got)
    # traps inside the planted listing must not add extra secret files
    secret_files = [f for f in r.findings
                    if f.metadata["check_id"]
                    == "container_image.layer_secret_file"]
    ev = " ".join(f.evidence for f in secret_files)
    assert ".env.example" not in ev and "id_rsa.pub" not in ev
    assert "ca-certificates" not in ev
    assert SECRET not in blob(r)
    assert all(f.confidence != "VERIFIED" for f in r.findings)
    assert {f.tier for f in r.findings} <= {"observed", "simulated"}


CLEAN_IMAGE = {
    "RepoTags": ["registry.example/app:1.4.2"],
    "created": "2026-01-02T03:04:05Z",
    "config": {
        "User": "10001:10001",
        "Env": ["PATH=/usr/bin", "MODE=prod", "API_TOKEN_FILE=/run/secrets/t"],
        "Labels": {"org.opencontainers.image.base.name": "python:3.12-slim"},
        "ExposedPorts": {"8080/tcp": {}},
        "Entrypoint": ["/app/run"],
    },
    "history": [{"created_by": "/bin/sh -c pip install -r requirements.txt"}],
    "files": ["/app/main.py", "/app/.env.example", "/etc/ssl/certs/ca.crt"],
    "packages": [{"name": "requests", "version": "2.32.3",
                  "ecosystem": "pypi"}],
}


def test_clean_image_fp0():
    r = analyze_container_image(CLEAN_IMAGE, source="clean.json")
    assert r.findings == [], [(f.metadata["check_id"], f.title)
                              for f in r.findings]
    assert r.summary["packages"] == 1
    assert r.sbom["bomFormat"] == "CycloneDX"
    assert r.sbom["components"][0]["purl"].startswith("pkg:pypi/requests@")


def test_missing_user_is_possible_absence():
    img = json.loads(json.dumps(CLEAN_IMAGE))
    del img["config"]["User"]
    r = analyze_container_image(img)
    f = [x for x in r.findings
         if x.metadata["check_id"] == "container_image.root_user"]
    assert f and f[0].confidence == "POSSIBLE"


def test_no_package_inventory_is_possible():
    img = json.loads(json.dumps(CLEAN_IMAGE))
    del img["packages"]
    r = analyze_container_image(img)
    f = [x for x in r.findings if x.metadata["check_id"]
         == "container_image.package_inventory_absent"]
    assert f and f[0].confidence == "POSSIBLE"
    assert r.sbom["components"] == []


def test_whiteout_secret_still_in_earlier_layer():
    data = {"layers": [
        {"id": "sha256:" + "b" * 64, "files": ["/app/.env", "/app/a.py"]},
        {"id": "sha256:" + "c" * 64, "files": ["/app/.wh..env"]},
    ], "config": {"User": "1000"}}
    r = analyze_container_image(data)
    f = [x for x in r.findings if x.metadata["check_id"]
         == "container_image.layer_secret_file"]
    assert len(f) == 1
    assert "earlier layer" in (f[0].description + f[0].evidence).lower()


def test_docker_inspect_list_and_oci_index():
    inspect = [json.loads(json.dumps(CLEAN_IMAGE))]
    assert analyze_container_image(inspect).findings == []
    oci = {
        "schemaVersion": 2,
        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "digest": "sha256:" + "d" * 64, "size": 123,
                       "annotations": {
                           "org.opencontainers.image.ref.name": "app:2.0"}}],
        "config_blob": CLEAN_IMAGE,
    }
    r = analyze_container_image(oci)
    assert r.findings == [], ids(r)
    assert r.summary["image_configs"] >= 1


def test_docker_save_manifest_listing():
    data = {
        "manifest.json": [{"Config": "abc.json",
                           "RepoTags": ["app:1.0"],
                           "Layers": ["l1/layer.tar", "l2/layer.tar"]}],
        "abc.json": CLEAN_IMAGE,
        "layer_files": {"/app/.env": "", "/app/main.py": ""},
    }
    r = analyze_container_image(data)
    assert "container_image.layer_secret_file" in ids(r)


# ---------------------------------------------------------------- packages

def pkgs(data, source=""):
    return {(p["ecosystem"], p["name"], p["version"])
            for p in extract_packages(data, source=source)}


def test_extract_dpkg_status_and_list():
    status = ("Package: openssl\nVersion: 3.0.2-0ubuntu1\n"
              "Architecture: amd64\n\nPackage: curl\n"
              "Version: 7.81.0-1\nArchitecture: amd64\n")
    assert ("deb", "openssl", "3.0.2-0ubuntu1") in pkgs(status)
    listing = ("Desired=Unknown/Install/Remove/Purge/Hold\n"
               "ii  libssl3:amd64  3.0.2-0ubuntu1  amd64  SSL library\n"
               "ii  zlib1g  1:1.2.11.dfsg-2  amd64  compression\n")
    got = pkgs(listing)
    assert ("deb", "libssl3", "3.0.2-0ubuntu1") in got
    assert ("deb", "zlib1g", "1:1.2.11.dfsg-2") in got


def test_extract_apk():
    db = "P:musl\nV:1.2.4-r0\nA:x86_64\n\nP:openssl\nV:3.1.4-r0\nA:x86_64\n"
    assert ("apk", "openssl", "3.1.4-r0") in pkgs(db)
    assert ("apk", "busybox", "1.36.1-r0") in pkgs("busybox-1.36.1-r0\n")
    assert ("apk", "ca-certificates", "20230506-r0") in pkgs(
        "ca-certificates-20230506-r0 x86_64 {ca} (MPL) [installed]\n")


def test_extract_pip_and_npm():
    assert ("pypi", "requests", "2.31.0") in pkgs("requests==2.31.0\n")
    table = "Package    Version\n---------- -------\nFlask      3.0.0\n"
    assert ("pypi", "flask", "3.0.0") in pkgs(table)
    npm_json = {"name": "app", "version": "1.0.0", "dependencies": {
        "lodash": {"version": "4.17.20"},
        "@scope/pkg": {"version": "2.0.0", "dependencies": {
            "left-pad": {"version": "1.3.0"}}}}}
    got = pkgs(npm_json)
    assert ("npm", "lodash", "4.17.20") in got
    assert ("npm", "@scope/pkg", "2.0.0") in got
    assert ("npm", "left-pad", "1.3.0") in got
    tree = "app@1.0.0 /app\n├── lodash@4.17.21\n└── @scope/pkg@2.0.0\n"
    assert ("npm", "lodash", "4.17.21") in pkgs(tree)


def test_extract_from_provided_files_dict():
    data = {"config": {"User": "1000"}, "files": {
        "/var/lib/dpkg/status": "Package: openssl\nVersion: 3.0.2\n\n",
        "/app/node_modules/lodash/package.json":
            json.dumps({"name": "lodash", "version": "4.17.21"}),
        "/etc/os-release": 'ID=debian\nVERSION_ID="11"\n',
        "/app/main.py": "print(1)\n",
    }}
    r = analyze_container_image(data)
    got = {(p["ecosystem"], p["name"]) for p in r.packages}
    assert ("deb", "openssl") in got and ("npm", "lodash") in got
    assert "container_image.base_image_eol" not in ids(r)  # debian 11


def test_os_release_eol():
    data = {"config": {"User": "1000"}, "files": {
        "/etc/os-release": 'ID=ubuntu\nVERSION_ID="16.04"\n'},
        "packages": [{"name": "curl", "version": "7.0", "ecosystem": "deb"}]}
    assert "container_image.base_image_eol" in ids(
        analyze_container_image(data))


def test_sbom_deterministic_and_purls():
    data = {"config": {"User": "1000"}, "packages": [
        {"name": "openssl", "version": "3.0.2", "ecosystem": "deb"},
        {"name": "lodash", "version": "4.17.21", "ecosystem": "npm"}]}
    a, b = analyze_container_image(data), analyze_container_image(data)
    assert a.sbom == b.sbom
    purls = {c["purl"] for c in a.sbom["components"]}
    assert any(p.startswith("pkg:deb/openssl@") for p in purls)
    assert any(p.startswith("pkg:npm/lodash@") for p in purls)


def test_cve_provided_advisory_osv_and_simplified():
    data = {"config": {"User": "1000"}, "packages": [
        {"name": "openssl", "version": "3.0.2", "ecosystem": "deb"},
        {"name": "requests", "version": "2.32.3", "ecosystem": "pypi"}]}
    advisories = [
        {"id": "CVE-2099-0001", "summary": "openssl flaw", "cvss": 7.5,
         "affected": [{"package": {"ecosystem": "Debian:11",
                                   "name": "openssl"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [
                           {"introduced": "0"}, {"fixed": "3.0.8"}]}]}]},
        {"id": "CVE-2099-0002", "ecosystem": "npm", "package": "requests",
         "vulnerable_range": "<99", "fixed_version": "99",
         "summary": "wrong ecosystem must not match"},
    ]
    r = analyze_container_image(data, advisories=advisories)
    vuln = [f for f in r.findings if f.metadata["check_id"]
            == "container_image.vulnerable_package"]
    assert len(vuln) == 1
    assert "CVE-2099-0001" in vuln[0].title
    assert vuln[0].severity == Severity.HIGH
    # fixed version does not match
    data["packages"][0]["version"] = "3.0.8"
    r2 = analyze_container_image(data, advisories=advisories)
    assert "container_image.vulnerable_package" not in ids(r2)


def test_cve_curated_hook_via_supply_chain():
    data = {"config": {"User": "1000"}, "packages": [
        {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}]}
    r = analyze_container_image(data)
    assert "container_image.vulnerable_package" in ids(r)


# ---------------------------------------------------------------- RBAC

def test_rbac_direct_cluster_admin_path():
    docs = [binding("b1", "cluster-admin", [sa("deployer", "ci")])]
    r = analyze_container_image(docs)
    f = [x for x in r.findings if x.metadata["check_id"]
         == "container_image.rbac_cluster_admin_path"]
    assert f and "deployer" in f[0].evidence
    assert r.rbac_paths and r.rbac_paths[0]["target"] == "cap:cluster-admin"
    assert r.graph["summary"]["nodes"] > 0


def test_rbac_wildcard_and_impersonate_and_escalate_paths():
    docs = [
        role("wild", [rule(["*"], ["*"], ["*"])]),
        binding("b-wild", "wild", [{"kind": "User", "name": "alice"}]),
        role("imp", [rule(["impersonate"], ["users", "groups"], [""])]),
        binding("b-imp", "imp", [sa("bot", "ops")]),
        role("esc", [rule(["escalate"], ["clusterroles"],
                          ["rbac.authorization.k8s.io"])]),
        binding("b-esc", "esc", [{"kind": "Group", "name": "devs"}]),
    ]
    r = analyze_container_image(docs)
    got = ids(r)
    assert "container_image.rbac_wildcard" in got
    assert "container_image.rbac_impersonate" in got
    assert "container_image.rbac_bind_escalate" in got
    subjects = {p["source"] for p in r.rbac_paths}
    assert any("alice" in s for s in subjects)
    assert any("bot" in s for s in subjects)
    assert any("devs" in s for s in subjects)


def test_rbac_combo_create_crb_plus_bind_only():
    combo = [
        role("combo", [
            rule(["create"], ["clusterrolebindings"],
                 ["rbac.authorization.k8s.io"]),
            rule(["bind"], ["clusterroles"],
                 ["rbac.authorization.k8s.io"])]),
        binding("b", "combo", [sa("combo-sa", "ops")]),
    ]
    assert analyze_container_image(combo).rbac_paths
    alone = [
        role("alone", [rule(["create", "update"], ["clusterrolebindings",
                                                   "clusterroles"],
                            ["rbac.authorization.k8s.io"])]),
        binding("b", "alone", [sa("alone-sa", "ops")]),
    ]
    r = analyze_container_image(alone)
    assert r.rbac_paths == []
    assert "container_image.rbac_cluster_admin_path" not in ids(r)


def test_rbac_namespaced_role_is_not_cluster_admin_trap():
    docs = [
        role("ns-admin", [
            rule(["bind", "escalate"], ["roles", "rolebindings"],
                 ["rbac.authorization.k8s.io"]),
            rule(["create"], ["pods"]),
            rule(["get", "list"], ["secrets"]),
            rule(["create"], ["pods/exec"]),
        ], ns="team-a"),
        binding("b", "ns-admin", [sa("dev", "team-a")], ns="team-a"),
        # a namespaced Role literally named cluster-admin
        role("cluster-admin", [rule(["get"], ["configmaps"])], ns="team-a"),
        binding("b2", "cluster-admin", [sa("reader", "team-a")],
                ns="team-a"),
    ]
    r = analyze_container_image(docs)
    assert r.rbac_paths == [], r.rbac_paths
    assert "container_image.rbac_cluster_admin_path" not in ids(r)
    got = ids(r)
    assert "container_image.rbac_bind_escalate" in got
    assert "container_image.rbac_pods_create" in got
    assert "container_image.rbac_secrets_read" in got
    assert "container_image.rbac_pods_exec" in got


def test_rbac_pods_create_reaches_privileged_sa_transitively():
    docs = [
        binding("admin-b", "cluster-admin", [sa("root-sa", "kube-system")]),
        role("podmaker", [rule(["create"], ["pods"])], ns="kube-system"),
        binding("pm-b", "podmaker", [sa("dev", "team-a")],
                ns="kube-system"),
        doc("ServiceAccount", "root-sa", "kube-system"),
    ]
    r = analyze_container_image(docs)
    sources = {p["source"] for p in r.rbac_paths}
    assert any("dev" in s for s in sources), r.rbac_paths
    dev_path = [p for p in r.rbac_paths if "dev" in p["source"]][0]
    assert "root-sa" in dev_path["path"]


def test_rbac_impersonate_restricted_resourcenames_no_path():
    docs = [
        role("imp", [rule(["impersonate"], ["serviceaccounts"], [""],
                          resourceNames=["reader"])]),
        binding("b", "imp", [sa("bot", "ops")]),
    ]
    r = analyze_container_image(docs)
    assert "container_image.rbac_impersonate" in ids(r)
    assert r.rbac_paths == []


def test_rbac_clusterrole_bound_in_namespace_is_scoped_trap():
    docs = [
        role("wild", [rule(["*"], ["*"], ["*"])]),
        binding("b", "wild", [sa("app", "team-a")], ns="team-a",
                role_kind="ClusterRole"),
        role("imp", [rule(["impersonate"], ["groups"], [""],
                          resourceNames=["system:masters"])]),
        binding("b2", "imp", [{"kind": "User", "name": "mallory"}]),
    ]
    r = analyze_container_image(docs)
    sources = {p["source"] for p in r.rbac_paths}
    assert not any("app" in s for s in sources), r.rbac_paths
    assert any("mallory" in s for s in sources), r.rbac_paths


def test_rbac_sa_token_and_anonymous_and_dangling():
    docs = [
        role("tok", [rule(["create"], ["serviceaccounts/token"])], ns="ops"),
        binding("b", "tok", [sa("bot", "ops")], ns="ops"),
        role("reader", [rule(["get"], ["configmaps"])], ns="ops"),
        binding("anon", "reader",
                [{"kind": "User", "name": "system:anonymous"}], ns="ops"),
        binding("dangle", "no-such-role", [sa("x", "ops")], ns="ops"),
        binding("view-b", "view", [sa("viewer", "ops")], ns="ops",
                role_kind="ClusterRole"),
    ]
    r = analyze_container_image(docs)
    got = ids(r)
    assert "container_image.rbac_sa_token_create" in got
    assert "container_image.rbac_anonymous_subject" in got
    dangling = [f for f in r.findings if f.metadata["check_id"]
                == "container_image.rbac_dangling_binding"]
    assert len(dangling) == 1 and dangling[0].confidence == "POSSIBLE"
    assert r.rbac_paths == []


def test_rbac_aggregation_rule():
    docs = [
        role("agg", [], labels={}),
        role("member", [rule(["*"], ["*"], ["*"])],
             labels={"rbac.example/aggregate": "true"}),
        binding("b", "agg", [sa("agg-sa", "ops")]),
    ]
    docs[0]["aggregationRule"] = {"clusterRoleSelectors": [
        {"matchLabels": {"rbac.example/aggregate": "true"}}]}
    r = analyze_container_image(docs)
    assert any("agg-sa" in p["source"] for p in r.rbac_paths)


def test_rbac_clean_view_only_fp0():
    docs = [
        role("reader", [rule(["get", "list"], ["configmaps", "services"])],
             ns="team-a"),
        binding("b", "reader", [sa("app", "team-a")], ns="team-a"),
    ]
    r = analyze_container_image(docs)
    assert r.findings == [], ids(r)
    g = build_rbac_graph(docs)
    assert g.summary()["nodes"] >= 2


# ---------------------------------------------------------------- PSS

def workload(name="app", ns="team-a", pod_spec=None, kind="Deployment"):
    spec = pod_spec or {}
    if kind == "Pod":
        return doc("Pod", name, ns, spec=spec)
    return doc(kind, name, ns, apiVersion="apps/v1",
               spec={"template": {"metadata": {"labels": {"app": name}},
                                  "spec": spec}})


RESTRICTED_OK = {
    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{
        "name": "app", "image": "app:1.0",
        "securityContext": {
            "allowPrivilegeEscalation": False, "runAsNonRoot": True,
            "runAsUser": 10001,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"}}}],
}


def test_pss_restricted_pass_nonroot_trap():
    r = analyze_container_image([workload(pod_spec=RESTRICTED_OK)])
    pss = [f for f in r.findings if "pss_" in f.metadata["check_id"]]
    assert pss == [], [(f.metadata["check_id"], f.evidence) for f in pss]
    sim = simulate_pss([workload(pod_spec=RESTRICTED_OK)])
    assert sim and sim[0]["restricted"] == [] and sim[0]["baseline"] == []


def test_pss_baseline_and_restricted_violations():
    bad = {"hostNetwork": True,
           "volumes": [{"name": "h", "hostPath": {"path": "/"}}],
           "containers": [{"name": "app", "image": "app:1.0",
                           "securityContext": {"privileged": True,
                                               "runAsUser": 0}}]}
    r = analyze_container_image([workload(pod_spec=bad)])
    got = ids(r)
    assert "container_image.pss_baseline_violation" in got
    assert "container_image.pss_restricted_violation" in got
    f = [x for x in r.findings if x.metadata["check_id"]
         == "container_image.pss_restricted_violation"][0]
    assert f.tier == "simulated"
    assert "privileged" in f.evidence


def test_pss_restricted_only_when_baseline_ok():
    spec = {"securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
            "containers": [{"name": "app", "image": "app:1.0",
                            "securityContext": {"runAsNonRoot": True}}]}
    r = analyze_container_image([workload(pod_spec=spec)])
    got = ids(r)
    assert "container_image.pss_restricted_violation" in got
    assert "container_image.pss_baseline_violation" not in got


def test_pss_namespace_enforce_label_in_metadata():
    ns = doc("Namespace", "team-a")
    ns["metadata"]["labels"] = {
        "pod-security.kubernetes.io/enforce": "restricted"}
    r = analyze_container_image([ns, workload(pod_spec={"containers": [
        {"name": "a", "image": "a:1"}]})])
    f = [x for x in r.findings if "pss_" in x.metadata["check_id"]]
    assert f and any(x.metadata.get("pss_enforce") == "restricted"
                     for x in f)


# ---------------------------------------------------------------- netpol

def netpol(name, ns, egress=None, ingress=None, selector=None):
    spec = {"podSelector": selector if selector is not None else {},
            "policyTypes": ["Ingress", "Egress"]}
    if egress is not None:
        spec["egress"] = egress
    if ingress is not None:
        spec["ingress"] = ingress
    return doc("NetworkPolicy", name, ns,
               apiVersion="networking.k8s.io/v1", spec=spec)


def test_netpol_metadata_explicit_and_allow_all():
    explicit = [netpol("p", "team-a", egress=[
        {"to": [{"ipBlock": {"cidr": "169.254.169.254/32"}}],
         "ports": [{"port": 80}]}])]
    assert "container_image.netpol_metadata_egress" in ids(
        analyze_container_image(explicit))
    allow_all = [netpol("p", "team-a", egress=[{}])]
    assert "container_image.netpol_metadata_egress" in ids(
        analyze_container_image(allow_all))
    v6 = [netpol("p", "team-a", egress=[
        {"to": [{"ipBlock": {"cidr": "fd00:ec2::254/128"}}]}])]
    assert "container_image.netpol_metadata_egress" in ids(
        analyze_container_image(v6))


def test_netpol_except_metadata_and_deny_traps():
    excepted = [netpol("p", "team-a", egress=[
        {"to": [{"ipBlock": {"cidr": "0.0.0.0/0",
                             "except": ["169.254.169.254/32"]}}]}])]
    assert "container_image.netpol_metadata_egress" not in ids(
        analyze_container_image(excepted))
    deny_plus_dns = [
        netpol("default-deny", "team-a", egress=[], ingress=[]),
        netpol("dns", "team-a", egress=[
            {"to": [{"namespaceSelector": {
                "matchLabels": {"kubernetes.io/metadata.name":
                                "kube-system"}}}],
             "ports": [{"port": 53, "protocol": "UDP"}]}]),
        workload(pod_spec=RESTRICTED_OK),
    ]
    r = analyze_container_image(deny_plus_dns)
    assert "container_image.netpol_metadata_egress" not in ids(r)
    assert "container_image.netpol_no_egress_policy" not in ids(r)
    # metadata IP on a non-HTTP port only is not the metadata service
    dns_port = [netpol("p", "team-a", egress=[
        {"to": [{"ipBlock": {"cidr": "169.254.169.254/32"}}],
         "ports": [{"port": 53, "protocol": "UDP"}]}])]
    assert "container_image.netpol_metadata_egress" not in ids(
        analyze_container_image(dns_port))


def test_netpol_no_egress_policy_absence_possible():
    r = analyze_container_image([workload(pod_spec=RESTRICTED_OK)])
    f = [x for x in r.findings if x.metadata["check_id"]
         == "container_image.netpol_no_egress_policy"]
    assert f and f[0].confidence == "POSSIBLE"


def test_clean_k8s_bundle_fp0():
    docs = [
        workload(pod_spec=RESTRICTED_OK),
        netpol("default-deny", "team-a", egress=[], ingress=[]),
        role("reader", [rule(["get"], ["configmaps"])], ns="team-a"),
        binding("b", "reader", [sa("app", "team-a")], ns="team-a"),
    ]
    r = analyze_container_image(docs)
    assert r.findings == [], [(f.metadata["check_id"], f.title)
                              for f in r.findings]


# ---------------------------------------------------------------- inputs

YAML_DOCS = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
  - verbs: [get, list]
    resources: [secrets]
    apiGroups: [""]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: b
roleRef:
  kind: ClusterRole
  name: secret-reader
  apiGroup: rbac.authorization.k8s.io
subjects:
  - kind: ServiceAccount
    name: bot
    namespace: ops
"""


def test_yaml_and_json_string_inputs():
    r = analyze_container_image(YAML_DOCS, source="rbac.yaml")
    assert "container_image.rbac_secrets_read" in ids(r)
    r2 = analyze_container_image(json.dumps(CLEAN_IMAGE), source="i.json")
    assert r2.findings == []
    listing = "/app/main.py\n/app/.env\n/usr/bin/curl\n"
    r3 = analyze_container_image(listing, source="layer.txt")
    assert "container_image.layer_secret_file" in ids(r3)


def test_malformed_safe_and_deterministic():
    for junk in (None, 42, 3.5, object(), "", "   ", "{not json",
                 {"kind": "Role", "rules": "nope"},
                 [{"kind": None}, None, "x", 7],
                 {"config": {"Env": [None, 5, {"a": 1}], "User": ["x"]}}):
        r = analyze_container_image(junk)
        assert isinstance(r.findings, list)
    cyclic = {"config": {"User": "1000"}}
    cyclic["self"] = cyclic
    assert analyze_container_image(cyclic).findings is not None
    big = {"files": [f"/app/f{i}.py" for i in range(60000)],
           "config": {"User": "1000"}}
    r = analyze_container_image(big)
    assert r.summary["truncated"] is True
    a = analyze_container_image(PLANTED_IMAGE)
    b = analyze_container_image(PLANTED_IMAGE)
    assert [f.title for f in a.findings] == [f.title for f in b.findings]
    assert a.summary == b.summary


def test_paths_and_scanner(tmp_path):
    (tmp_path / "rbac.yaml").write_text(YAML_DOCS)
    (tmp_path / "image.json").write_text(json.dumps(CLEAN_IMAGE))
    (tmp_path / "dpkg.txt").write_text(
        "ii  openssl  3.0.2  amd64  ssl\n")
    r = analyze_container_image_paths(
        [str(tmp_path), str(tmp_path / "missing.yaml")])
    assert "container_image.rbac_secrets_read" in ids(r)
    assert any(p["name"] == "openssl" for p in r.packages)
    assert r.errors  # missing path recorded
    scanner = ContainerImageScanner(settings=SimpleNamespace(
        container_image_paths=[str(tmp_path / "rbac.yaml")]))
    scan = scanner.scan()
    assert scan.scanner_name == "container_image"
    assert scan.findings
    disabled = ContainerImageScanner(settings=SimpleNamespace())
    assert disabled.scan().metadata.get("enabled") is False


def test_docker_save_tar_listing_via_paths(tmp_path):
    tar_path = tmp_path / "image.tar"
    manifest = json.dumps([{"Config": "cfg.json", "RepoTags": ["app:1.0"],
                            "Layers": ["l1/layer.tar"]}]).encode()
    cfg = json.dumps(CLEAN_IMAGE).encode()
    with tarfile.open(tar_path, "w") as tf:
        for name, data in (("manifest.json", manifest), ("cfg.json", cfg),
                           ("l1/layer.tar", b"not-a-real-layer"),
                           ("app/.env", b"x")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    r = analyze_container_image_paths([str(tar_path)])
    assert "container_image.layer_secret_file" in ids(r)
    assert r.summary["image_configs"] >= 1


def test_oci_layout_dir_via_paths(tmp_path):
    import hashlib
    blobs = tmp_path / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    cfg = json.dumps(CLEAN_IMAGE).encode()
    cfg_digest = hashlib.sha256(cfg).hexdigest()
    (blobs / cfg_digest).write_bytes(cfg)
    manifest = json.dumps({
        "schemaVersion": 2,
        "config": {"digest": f"sha256:{cfg_digest}", "size": len(cfg)},
        "layers": [{"digest": "sha256:" + "e" * 64, "size": 10}],
    }).encode()
    man_digest = hashlib.sha256(manifest).hexdigest()
    (blobs / man_digest).write_bytes(manifest)
    (tmp_path / "oci-layout").write_text(
        json.dumps({"imageLayoutVersion": "1.0.0"}))
    (tmp_path / "index.json").write_text(json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": f"sha256:{man_digest}",
                       "size": len(manifest),
                       "annotations": {
                           "org.opencontainers.image.ref.name": "app:1.0"}}]}))
    r = analyze_container_image_paths([str(tmp_path)])
    assert r.summary["image_configs"] >= 1
    assert r.findings == [], ids(r)


def test_catalog_and_summary_shape():
    r = analyze_container_image(PLANTED_IMAGE)
    assert set(CHECK_IDS) >= ids(r)
    assert r.summary["checks_catalog"] == list(CHECK_IDS)
    assert r.summary["checks_total"] == len(CHECK_IDS)
    assert r.summary["by_tier"]
    assert TOKEN not in blob(analyze_container_image(
        {"config": {"User": "1000", "Env": [f"GH={TOKEN}"]},
         "packages": [{"name": "x", "version": "1", "ecosystem": "pypi"}]}))
