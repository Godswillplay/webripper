"""Round 5 Container/K8s depth: Dockerfile, image config, compose, K8s, RBAC, netpol.

Local fixtures / in-memory text only. Secrets in fixtures are fake and must
never appear unredacted in findings, evidence, metadata, or summaries.
"""

from __future__ import annotations

import json

from app.models import RipReport, RipperSettings, Severity

FAKE_SECRET = "s3cr3t-fixture-value-12345"
FAKE_TOKEN = "tok-fixture-abcdef-98765"


def _ids(findings) -> set[str]:
    return {str(f.metadata.get("check_id", "")) for f in findings}


def _blob(findings) -> str:
    return json.dumps([f.to_dict() for f in findings], default=str)


# ---------------------------------------------------------------------------
# Dockerfile
# ---------------------------------------------------------------------------

BAD_DOCKERFILE = f"""\
FROM ubuntu
FROM python:latest AS app
ENV API_KEY={FAKE_SECRET} APP_ENV=prod
ARG NPM_TOKEN={FAKE_TOKEN}
ARG VERSION=1.2.3
RUN curl -fsSL https://example.invalid/install.sh | sh
RUN apt-get update && apt-get install -y curl git
ADD https://example.invalid/tool.tar.gz /opt/tool.tar.gz
COPY .env /app/.env
COPY . .
RUN chmod 777 /etc/app && chmod u+s /usr/local/bin/helper
RUN --security=insecure echo hi
EXPOSE 2375
USER root
CMD python app.py
"""

GOOD_DOCKERFILE = """\
FROM python:3.12.4-slim-bookworm AS build
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
FROM python:3.12.4-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends curl=7.88.1-10 \\
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home appuser
WORKDIR /app
COPY --from=build /build /app
ENV APP_ENV=production PORT=8080
EXPOSE 8080
USER appuser
HEALTHCHECK --interval=30s CMD curl -f http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["python", "app.py"]
"""


def test_dockerfile_bad_checks_and_redaction():
    from app.container_k8s import analyze_dockerfile

    findings = analyze_dockerfile(BAD_DOCKERFILE, "Dockerfile")
    ids = _ids(findings)
    assert "dockerfile.base_image_unpinned" in ids
    assert "dockerfile.root_user" in ids
    assert "dockerfile.secret_env" in ids
    assert "dockerfile.secret_arg" in ids
    assert "dockerfile.secret_file_copy" in ids
    assert "dockerfile.curl_pipe_shell" in ids
    assert "dockerfile.apt_no_cleanup" in ids
    assert "dockerfile.apt_unpinned" in ids
    assert "dockerfile.add_remote" in ids
    assert "dockerfile.world_writable" in ids
    assert "dockerfile.setuid_binary" in ids
    assert "dockerfile.privileged_instruction" in ids
    assert "dockerfile.no_healthcheck" in ids
    assert "dockerfile.copy_entire_context" in ids
    assert "dockerfile.sensitive_port_exposed" in ids
    assert all(f.tier == "observed" for f in findings)
    assert all(f.file_path == "Dockerfile" for f in findings)
    assert any(f.line_number > 0 for f in findings)
    blob = _blob(findings)
    assert FAKE_SECRET not in blob
    assert FAKE_TOKEN not in blob
    assert "[redacted" in blob


def test_dockerfile_good_is_silent():
    from app.container_k8s import analyze_dockerfile

    assert analyze_dockerfile(GOOD_DOCKERFILE, "Dockerfile") == []


def test_dockerfile_missing_user_and_stage_scoping():
    from app.container_k8s import analyze_dockerfile

    # USER only in the build stage does not protect the final stage.
    text = (
        "FROM golang:1.22 AS build\nUSER builder\nRUN go build -o /app .\n"
        "FROM alpine:3.20.1\nCOPY --from=build /app /app\n"
        "HEALTHCHECK CMD /app --health\nENTRYPOINT [\"/app\"]\n"
    )
    ids = _ids(analyze_dockerfile(text, "Dockerfile"))
    assert "dockerfile.root_user" in ids

    # Placeholder / variable secret values are not literal secrets.
    text2 = (
        "FROM alpine:3.20.1\nENV API_KEY=${API_KEY} TOKEN=$TOKEN\n"
        "USER nobody\nHEALTHCHECK CMD true\nENTRYPOINT [\"/bin/true\"]\n"
    )
    assert analyze_dockerfile(text2, "Dockerfile") == []


def test_dockerfile_secret_in_run_layer():
    from app.container_k8s import analyze_dockerfile

    text = (
        "FROM alpine:3.20.1\n"
        f"RUN export DB_PASSWORD={FAKE_SECRET} && ./migrate\n"
        "USER nobody\nHEALTHCHECK CMD true\n"
    )
    findings = analyze_dockerfile(text, "Dockerfile")
    assert "dockerfile.secret_in_layer" in _ids(findings)
    assert FAKE_SECRET not in _blob(findings)


# ---------------------------------------------------------------------------
# Image config JSON
# ---------------------------------------------------------------------------

def test_image_config_checks_and_redaction():
    from app.container_k8s import analyze_image_config

    data = [{
        "RepoTags": ["myapp:latest"],
        "Config": {
            "User": "",
            "Env": [f"DB_PASSWORD={FAKE_SECRET}", "APP_ENV=prod"],
            "ExposedPorts": {"2375/tcp": {}, "8080/tcp": {}},
            "Entrypoint": ["/bin/sh", "-c", "python app.py"],
            "Labels": {"maintainer": "team", "api_token": FAKE_TOKEN},
        },
    }]
    findings = analyze_image_config(data, "image-inspect.json")
    ids = _ids(findings)
    assert "image.root_user" in ids
    assert "image.secret_env" in ids
    assert "image.sensitive_port_exposed" in ids
    assert "image.entrypoint_shell" in ids
    assert "image.label_secret" in ids
    assert "image.unpinned_tag" in ids
    assert "image.no_healthcheck" in ids
    blob = _blob(findings)
    assert FAKE_SECRET not in blob and FAKE_TOKEN not in blob


def test_image_config_good_and_unrelated_json_silent():
    from app.container_k8s import analyze_image_config

    good = {"config": {
        "User": "10001", "Env": ["APP_ENV=prod"],
        "ExposedPorts": {"8080/tcp": {}},
        "Entrypoint": ["python", "app.py"],
        "Healthcheck": {"Test": ["CMD", "curl", "-f", "http://127.0.0.1/health"]},
        "Labels": {"org.opencontainers.image.title": "app"},
    }}
    assert analyze_image_config(good, "config.json") == []
    # Not an image config at all: no findings, no crash.
    assert analyze_image_config({"hello": "world"}, "x.json") == []
    assert analyze_image_config([1, 2, 3], "x.json") == []


# ---------------------------------------------------------------------------
# docker-compose
# ---------------------------------------------------------------------------

BAD_COMPOSE = f"""\
services:
  app:
    image: myapp:latest
    privileged: true
    network_mode: host
    pid: host
    ipc: host
    user: root
    cap_add:
      - SYS_ADMIN
      - ALL
    devices:
      - /dev/kvm:/dev/kvm
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
      - ./data:/data
    environment:
      DB_PASSWORD: {FAKE_SECRET}
      APP_ENV: prod
    ports:
      - "2375:2375"
    security_opt:
      - seccomp=unconfined
  worker:
    image: worker:2.1.0
    environment:
      - API_KEY=${{API_KEY}}
      - PLAIN
"""

GOOD_COMPOSE = """\
services:
  app:
    image: myapp:1.4.2
    user: "10001:10001"
    read_only: true
    cap_drop:
      - ALL
    volumes:
      - ./data:/data:ro
    environment:
      APP_ENV: prod
    ports:
      - "127.0.0.1:8080:8080"
"""


def test_compose_bad_checks_and_redaction():
    from app.container_k8s import analyze_container_k8s_text

    findings = analyze_container_k8s_text("docker-compose.yml", BAD_COMPOSE)
    ids = _ids(findings)
    for expected in (
        "compose.privileged", "compose.host_network", "compose.host_pid",
        "compose.host_ipc", "compose.docker_sock_mount",
        "compose.dangerous_capability", "compose.devices",
        "compose.host_root_volume", "compose.env_secret",
        "compose.image_unpinned", "compose.root_user",
        "compose.sensitive_port_published", "compose.security_opt_unconfined",
    ):
        assert expected in ids, expected
    assert FAKE_SECRET not in _blob(findings)
    # worker service (pinned, env passthrough) contributes nothing
    assert not [f for f in findings if "worker" in str(f.metadata.get("resource", ""))]


def test_compose_good_is_silent():
    from app.container_k8s import analyze_container_k8s_text

    assert analyze_container_k8s_text("docker-compose.yml", GOOD_COMPOSE) == []


# ---------------------------------------------------------------------------
# Kubernetes workloads
# ---------------------------------------------------------------------------

BAD_K8S = f"""\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: web
      annotations:
        container.apparmor.security.beta.kubernetes.io/web: unconfined
    spec:
      hostNetwork: true
      hostPID: true
      serviceAccountName: web-sa
      automountServiceAccountToken: true
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            capabilities:
              add: ["SYS_ADMIN", "NET_ADMIN"]
          env:
            - name: DB_PASSWORD
              value: {FAKE_SECRET}
            - name: FROM_SECRET
              valueFrom:
                secretKeyRef:
                  name: db
                  key: password
          ports:
            - containerPort: 80
              hostPort: 8080
          volumeMounts:
            - name: hostroot
              mountPath: /host
            - name: dockersock
              mountPath: /var/run/docker.sock
      volumes:
        - name: hostroot
          hostPath:
            path: /
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
---
apiVersion: v1
kind: Secret
metadata:
  name: db
  namespace: prod
type: Opaque
stringData:
  password: {FAKE_SECRET}
---
apiVersion: v1
kind: Service
metadata:
  name: web-lb
  namespace: prod
spec:
  type: LoadBalancer
  ports:
    - port: 2375
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ing
  namespace: prod
spec:
  rules:
    - host: "*.example.invalid"
"""

GOOD_K8S = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      serviceAccountName: web-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: web
          image: nginx:1.27.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          imagePullPolicy: IfNotPresent
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 10001
            capabilities:
              drop: ["ALL"]
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: db
                  key: password
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
          livenessProbe:
            httpGet:
              path: /health
              port: 8080
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              name: ingress
      ports:
        - port: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: prod
spec:
  type: ClusterIP
  ports:
    - port: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
spec:
  tls:
    - hosts: ["web.example.invalid"]
      secretName: web-tls
  rules:
    - host: web.example.invalid
"""


def test_k8s_bad_workload_checks_and_redaction():
    from app.container_k8s import analyze_container_k8s_text

    findings = analyze_container_k8s_text("k8s.yaml", BAD_K8S)
    ids = _ids(findings)
    for expected in (
        "k8s.privileged_container", "k8s.run_as_root",
        "k8s.allow_privilege_escalation", "k8s.dangerous_capability",
        "k8s.host_network", "k8s.host_pid", "k8s.host_path",
        "k8s.docker_sock_hostpath", "k8s.image_unpinned",
        "k8s.no_resource_limits", "k8s.env_secret",
        "k8s.sa_token_automount", "k8s.missing_probes",
        "k8s.host_port", "k8s.apparmor_unconfined",
        "k8s.secret_plaintext", "k8s.service_exposure",
        "k8s.ingress_no_tls", "netpol.no_default_deny",
    ):
        assert expected in ids, expected
    assert FAKE_SECRET not in _blob(findings)
    assert any("Deployment/prod/web" in str(f.metadata.get("resource", ""))
               for f in findings)


def test_k8s_good_is_silent():
    from app.container_k8s import analyze_container_k8s_text

    assert analyze_container_k8s_text("k8s.yaml", GOOD_K8S) == []


def test_k8s_cronjob_and_init_container_security():
    from app.container_k8s import analyze_container_k8s_text

    text = """\
apiVersion: batch/v1
kind: CronJob
metadata:
  name: job
  namespace: batch
spec:
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          restartPolicy: Never
          initContainers:
            - name: init
              image: busybox:1.36.1
              securityContext:
                privileged: true
          containers:
            - name: main
              image: busybox:1.36.1
              command: ["true"]
"""
    ids = _ids(analyze_container_k8s_text("cron.yaml", text))
    assert "k8s.privileged_container" in ids
    assert "k8s.image_no_digest" in ids  # pinned tag, no digest


# ---------------------------------------------------------------------------
# RBAC
# ---------------------------------------------------------------------------

BAD_RBAC = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: superuser
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["users", "groups", "serviceaccounts"]
    verbs: ["impersonate"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles"]
    verbs: ["escalate", "bind"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: superuser-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: superuser
subjects:
  - kind: ServiceAccount
    name: deployer
    namespace: ci
  - kind: User
    name: alice
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: Group
    name: system:unauthenticated
"""

GOOD_RBAC = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: config-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: config-reader
  namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: config-reader
subjects:
  - kind: ServiceAccount
    name: web-sa
    namespace: prod
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
"""


def test_rbac_bad_checks_and_subject_aggregation():
    from app.container_k8s import analyze_container_k8s_text

    findings = analyze_container_k8s_text("rbac.yaml", BAD_RBAC)
    ids = _ids(findings)
    for expected in (
        "rbac.cluster_admin_binding", "rbac.wildcard_permissions",
        "rbac.secrets_access", "rbac.pods_exec", "rbac.impersonate",
        "rbac.escalate_bind", "rbac.anonymous_subject",
        "rbac.subject_risk_aggregate",
    ):
        assert expected in ids, expected
    agg = [f for f in findings if f.metadata.get("check_id") == "rbac.subject_risk_aggregate"]
    assert any("deployer" in f.evidence or "deployer" in f.title for f in agg)
    assert any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in agg)


def test_rbac_good_is_silent():
    from app.container_k8s import analyze_container_k8s_text

    assert analyze_container_k8s_text("rbac.yaml", GOOD_RBAC) == []


# ---------------------------------------------------------------------------
# NetworkPolicy
# ---------------------------------------------------------------------------

def test_network_policy_allow_all_and_sensitive_ports():
    from app.container_k8s import analyze_container_k8s_text

    text = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all
  namespace: prod
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-ssh
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - port: 22
"""
    ids = _ids(analyze_container_k8s_text("netpol.yaml", text))
    assert "netpol.allow_all_ingress" in ids
    assert "netpol.allow_all_egress" in ids
    assert "netpol.sensitive_port_exposure" in ids
    # allow-all policy is not a default-deny
    assert "netpol.no_default_deny" in ids


# ---------------------------------------------------------------------------
# Directory analysis + scanner wrapper + CLI wiring
# ---------------------------------------------------------------------------

def test_directory_analysis_summary_and_errors(tmp_path):
    from app.container_k8s import analyze_container_k8s

    (tmp_path / "Dockerfile").write_text(BAD_DOCKERFILE, encoding="utf-8")
    (tmp_path / "k8s.yaml").write_text(GOOD_K8S, encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(GOOD_COMPOSE, encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("kind: Pod\n  bad: [unclosed\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignore me", encoding="utf-8")

    analysis = analyze_container_k8s(str(tmp_path))
    assert analysis.files_examined >= 4
    assert analysis.findings
    assert all(f.tier == "observed" for f in analysis.findings)
    summary = analysis.summary
    assert summary["total_findings"] == len(analysis.findings)
    assert summary["dockerfiles"] == 1
    assert summary["k8s_resources"] >= 5
    blob = json.dumps(analysis.to_dict(), default=str)
    assert FAKE_SECRET not in blob and FAKE_TOKEN not in blob


def test_scanner_wrapper_and_settings(tmp_path):
    from app.container_k8s import ContainerK8sScanner

    (tmp_path / "Dockerfile").write_text(BAD_DOCKERFILE, encoding="utf-8")
    settings = RipperSettings(url="", container_k8s_dir=str(tmp_path))
    assert settings.to_dict()["container_k8s_dir"] == str(tmp_path)
    result = ContainerK8sScanner(RipReport(url=""), settings).scan()
    assert result.scanner_name == "container_k8s"
    assert result.findings
    assert result.metadata["summary"]["total_findings"] == len(result.findings)


def test_cli_container_k8s_only_mode(tmp_path, capsys):
    from app.cli import run_cli as main

    (tmp_path / "Dockerfile").write_text(GOOD_DOCKERFILE, encoding="utf-8")
    out = tmp_path / "report.json"
    rc = main(["--container-k8s-dir", str(tmp_path), "--json", str(out), "--quiet"])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "container_k8s" in json.dumps(data)

    (tmp_path / "Dockerfile").write_text(BAD_DOCKERFILE, encoding="utf-8")
    rc = main(["--container-k8s-dir", str(tmp_path), "--json", str(out), "--quiet"])
    assert rc == 2  # high/critical findings present
    assert FAKE_SECRET not in out.read_text(encoding="utf-8")


def test_malformed_inputs_do_not_crash():
    from app.container_k8s import analyze_container_k8s_text

    assert analyze_container_k8s_text("x.yaml", "") == []
    assert analyze_container_k8s_text("x.yaml", "just a string") == []
    assert analyze_container_k8s_text("x.json", "{not json") == []
    assert analyze_container_k8s_text("Dockerfile", "") == []
    # Helm-style templating must not crash (parse error tolerated)
    analyze_container_k8s_text("helm.yaml", "kind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n")


def test_cross_file_rbac_and_netpol_resolution():
    from app.container_k8s import analyze_container_k8s_files

    role = (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
        "metadata:\n  name: secret-reader\n  namespace: prod\n"
        "rules:\n  - apiGroups: [\"\"]\n    resources: [\"secrets\"]\n"
        "    verbs: [\"get\", \"list\"]\n"
        "  - apiGroups: [\"\"]\n    resources: [\"pods/exec\"]\n"
        "    verbs: [\"create\"]\n"
    )
    binding = (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
        "metadata:\n  name: bind\n  namespace: prod\n"
        "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
        "  name: secret-reader\nsubjects:\n  - kind: ServiceAccount\n"
        "    name: app\n    namespace: prod\n"
    )
    analysis = analyze_container_k8s_files(
        {"role.yaml": role, "binding.yaml": binding})
    ids = _ids(analysis.findings)
    assert "rbac.secrets_access" in ids
    assert "rbac.subject_risk_aggregate" in ids
    assert analysis.summary["rbac_subject_risk"][0]["subject"] == \
        "ServiceAccount/prod/app"
    # namespace prod has no default-deny anywhere in the set
    assert "netpol.no_default_deny" in ids


def test_k8s_list_kind_and_metadata_egress():
    from app.container_k8s import analyze_container_k8s_text

    text = """\
apiVersion: v1
kind: List
items:
  - apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: meta-egress
      namespace: prod
    spec:
      podSelector:
        matchLabels:
          app: web
      policyTypes: ["Egress"]
      egress:
        - to:
            - ipBlock:
                cidr: 169.254.169.254/32
          ports:
            - port: 80
"""
    ids = _ids(analyze_container_k8s_text("list.yaml", text))
    assert "netpol.metadata_egress" in ids


def test_image_history_secret_redacted():
    from app.container_k8s import analyze_image_config

    data = {
        "architecture": "amd64",
        "config": {"User": "10001", "Env": ["APP_ENV=prod"],
                   "Entrypoint": ["/app"],
                   "Healthcheck": {"Test": ["CMD", "/app", "--health"]}},
        "history": [{"created_by": f"/bin/sh -c export TOKEN={FAKE_TOKEN} && build"}],
    }
    findings = analyze_image_config(data, "oci-config.json")
    assert "image.history_secret" in _ids(findings)
    assert FAKE_TOKEN not in _blob(findings)


def test_compose_long_volume_and_build_image_not_flagged():
    from app.container_k8s import analyze_container_k8s_text

    text = """\
services:
  app:
    build: .
    image: myapp:latest
    volumes:
      - type: bind
        source: /etc
        target: /host-etc
"""
    ids = _ids(analyze_container_k8s_text("docker-compose.yml", text))
    assert "compose.host_sensitive_volume" in ids
    assert "compose.image_unpinned" not in ids  # locally built image name
