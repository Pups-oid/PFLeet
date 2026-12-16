"""Black-box security checks for a running Pfleet instance (HTTPS preview or Docker).

Usage:
    python scripts/security_audit.py [base_url]
Default base URL: https://127.0.0.1:9999

The script creates temporary users/channel/backup and cleans them up.
It is an application-level pentest (auth, RBAC, injection, headers, CORS,
secret leakage, rate limiting), not a substitute for a full infrastructure audit.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
import uuid
import warnings
from urllib.parse import urlparse

import httpx

warnings.filterwarnings("ignore")

BASE = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PFLEET_BASE_URL", "https://127.0.0.1:9999")).rstrip("/")
SUFFIX = uuid.uuid4().hex[:8]
PASSWORD = "Str0ng%Pass!" + SUFFIX
RESULTS: list[dict[str, str]] = []


def record(code: str, severity: str, status: str, title: str, evidence: str = "") -> None:
    RESULTS.append(
        {"code": code, "severity": severity, "status": status, "title": title, "evidence": evidence[:400]}
    )
    icon = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "info": "INFO"}.get(status, status.upper())
    print(f"[{icon}] {code}: {title}" + (f" — {evidence[:200]}" if evidence and status != "pass" else ""))


def check(code: str, severity: str, title: str, condition: bool, pass_evidence: str = "", fail_evidence: str = "") -> None:
    record(code, severity, "pass" if condition else "fail", title, pass_evidence if condition else fail_evidence)


def main() -> int:
    client = httpx.Client(base_url=BASE, verify=False, timeout=30.0)
    for _ in range(40):
        try:
            if client.get("/api/health").status_code == 200:
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        print("Target is not reachable:", BASE)
        return 2

    # ---------- TLS / transport
    parsed = urlparse(BASE)
    tls_host = parsed.hostname or "127.0.0.1"
    tls_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            with socket.create_connection((tls_host, tls_port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=tls_host):
                    record("TLS-01", "high", "fail", "TLS 1.0/1.1 accepted", "TLSv1_1 handshake succeeded")
        except Exception as exc:
            record("TLS-01", "high", "pass", "TLS 1.0/1.1 rejected", type(exc).__name__)
    except Exception as exc:
        record("TLS-01", "info", "warn", "Could not test legacy TLS", str(exc))

    index = client.get("/")
    h = {k.lower(): v for k, v in index.headers.items()}
    check("HDR-01", "medium", "HSTS header present", "strict-transport-security" in h, h.get("strict-transport-security", ""))
    check("HDR-02", "medium", "Content-Security-Policy present", "content-security-policy" in h, h.get("content-security-policy", ""))
    check("HDR-03", "low", "X-Content-Type-Options nosniff", h.get("x-content-type-options") == "nosniff")
    check("HDR-04", "low", "X-Frame-Options DENY", h.get("x-frame-options") == "DENY")
    check("HDR-05", "low", "Referrer-Policy set", bool(h.get("referrer-policy")))
    server = h.get("server", "")
    check("HDR-06", "info", "Server header does not disclose backend", "uvicorn" not in server.lower(), server or "absent", server)

    # ---------- anonymous access
    for path, label in (
        ("/api/nodes", "nodes"),
        ("/api/central/rules", "central rules"),
        ("/api/users", "users"),
        ("/api/audit", "audit"),
        ("/api/channels", "channels"),
        ("/api/packages/catalog", "package catalog"),
        ("/api/hygiene/summary", "hygiene"),
    ):
        r = client.get(path)
        check(f"AUTHZ-ANON-{label}", "high", f"Anonymous access denied: {label}", r.status_code == 401, "", f"HTTP {r.status_code}")

    docs = client.get("/api/docs")
    openapi = client.get("/api/openapi.json")
    record(
        "INFO-01", "low", "info" if docs.status_code == 200 else "pass",
        "API documentation exposure",
        f"/api/docs={docs.status_code}, /api/openapi.json={openapi.status_code} (acceptable for demo/dev; disable in production)",
    )

    # ---------- login, default creds, enumeration
    login = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    admin_ok = login.status_code == 200
    record(
        "AUTH-01", "high", "warn" if admin_ok else "pass",
        "Default admin/admin credentials active" if admin_ok else "Default admin/admin credentials rejected",
        "Change ADMIN_PASSWORD immediately in production" if admin_ok else "",
    )
    if not admin_ok:
        # try env-provided credentials
        login = client.post(
            "/api/auth/login",
            json={
                "username": os.environ.get("PFLEET_ADMIN_USER", "admin"),
                "password": os.environ.get("PFLEET_ADMIN_PASS", ""),
            },
        )
        admin_ok = login.status_code == 200
    if not admin_ok:
        print("Cannot authenticate as admin; aborting authenticated checks")
        return 2
    admin_headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    admin_id = login.json()["user"]["id"]

    wrong = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-" + SUFFIX})
    unknown = client.post("/api/auth/login", json={"username": "no-such-" + SUFFIX, "password": "wrong-" + SUFFIX})
    same_msg = wrong.status_code == unknown.status_code == 401 and wrong.json().get("detail") == unknown.json().get("detail")
    check("AUTH-02", "low", "No username enumeration via login error message", same_msg, "", f"{wrong.text} vs {unknown.text}")

    # rate limit (unique username)
    rl_user = "pentest-rl-" + SUFFIX
    statuses = []
    for _ in range(6):
        statuses.append(
            client.post("/api/auth/login", json={"username": rl_user, "password": "bad-pass"}).status_code
        )
    check("AUTH-03", "medium", "Login rate limiting (5 failures -> 429)", statuses[-1] == 429, "", str(statuses))

    # weak password handling on user creation (must be >= 8 chars after hardening)
    weak = client.post(
        "/api/users", headers=admin_headers,
        json={"username": "ptweak-" + SUFFIX, "password": "123456", "role": "viewer"},
    )
    check("AUTH-04", "medium", "Weak password (6 chars) rejected", weak.status_code in (400, 422), "", f"HTTP {weak.status_code}")
    if weak.status_code == 200:
        client.delete(f"/api/users/{weak.json()['id']}", headers=admin_headers)

    # ---------- create test users
    def make_user(name: str, role: str) -> tuple[int, dict[str, str]]:
        resp = client.post(
            "/api/users", headers=admin_headers,
            json={"username": name, "password": PASSWORD, "role": role},
        )
        assert resp.status_code == 200, resp.text
        uid = resp.json()["id"]
        tok = client.post("/api/auth/login", json={"username": name, "password": PASSWORD})
        assert tok.status_code == 200, tok.text
        return uid, {"Authorization": "Bearer " + tok.json()["access_token"]}

    viewer_id, viewer_headers = make_user("pt-viewer-" + SUFFIX, "viewer")
    operator_id, operator_headers = make_user("pt-operator-" + SUFFIX, "operator")
    temp_ids = [viewer_id, operator_id]

    # ---------- RBAC
    rbac: list[tuple[str, str, str, str, dict | None, int]] = [
        ("viewer", "GET", "/api/nodes", "allow", None, 200),
        ("viewer", "POST", "/api/nodes", "deny", {"name": "x", "base_url": "https://127.0.0.1:8100", "api_key": "k"}, 403),
        ("viewer", "POST", "/api/central/rules", "deny", {"name": "x", "spec": {"interface": ["lan"]}, "dry_run": True}, 403),
        ("viewer", "POST", "/api/packages/install", "deny", {"package_name": "pfSense-pkg-Suricata"}, 403),
        ("viewer", "GET", "/api/users", "deny", None, 403),
        ("viewer", "GET", "/api/audit", "deny", None, 403),
        ("viewer", "POST", "/api/channels", "deny", {"name": "x", "type": "webhook", "config": {"url": "https://example.com"}}, 403),
        ("operator", "GET", "/api/users", "deny", None, 403),
        ("operator", "GET", "/api/audit", "deny", None, 403),
        ("operator", "POST", "/api/packages/install", "deny", {"package_name": "pfSense-pkg-Suricata"}, 403),
        ("operator", "POST", "/api/central/remote-logging", "deny", {"config": {"enabled": False}}, 403),
        ("operator", "POST", "/api/central/rules", "allow", {"name": "PT dry", "spec": {"interface": ["lan"], "source": "lan", "destination": "any"}, "dry_run": True}, 200),
        ("operator", "POST", "/api/channels", "deny", {"name": "x", "type": "webhook", "config": {"url": "https://example.com"}}, 403),
        ("admin", "GET", "/api/users", "allow", None, 200),
        ("admin", "GET", "/api/audit", "allow", None, 200),
    ]
    for role, method, path, expectation, payload, expected_status in rbac:
        headers = {"viewer": viewer_headers, "operator": operator_headers, "admin": admin_headers}[role]
        resp = client.request(method, path, headers=headers, json=payload)
        ok = resp.status_code == expected_status
        check(
            f"RBAC-{role}-{method}-{path}",
            "high",
            f"{role} {expectation} {method} {path}",
            ok,
            "",
            f"expected {expected_status}, got {resp.status_code}",
        )

    # ---------- JWT
    token = viewer_headers["Authorization"].split(" ", 1)[1]
    header_b64, payload_b64, _sig = token.split(".")
    import base64

    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))
    payload["role"] = "admin"
    new_payload = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    none_token = f"{base64.urlsafe_b64encode(b'{\"alg\":\"none\",\"typ\":\"JWT\"}').decode().rstrip('=')}.{new_payload}."
    r_none = client.get("/api/users", headers={"Authorization": f"Bearer {none_token}"})
    check("JWT-01", "critical", "JWT alg=none rejected", r_none.status_code == 401, "", f"HTTP {r_none.status_code}")

    import hmac
    import hashlib

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    hdr = b64(b'{"alg":"HS256","typ":"JWT"}')
    body = b64(json.dumps(payload).encode())
    sig = b64(hmac.new(b"wrong-secret-0123456789abcdef0123456789", f"{hdr}.{body}".encode(), hashlib.sha256).digest())
    r_forged = client.get("/api/users", headers={"Authorization": f"Bearer {hdr}.{body}.{sig}"})
    check("JWT-02", "critical", "JWT with foreign secret rejected", r_forged.status_code == 401, "", f"HTTP {r_forged.status_code}")
    r_bad = client.get("/api/nodes", headers={"Authorization": "Bearer not.a.token"})
    check("JWT-03", "high", "Malformed token rejected", r_bad.status_code == 401, "", f"HTTP {r_bad.status_code}")

    # disabled user's token must stop working
    temp_id, temp_headers = make_user("pt-disabled-" + SUFFIX, "viewer")
    client.patch(f"/api/users/{temp_id}", headers=admin_headers, json={"is_active": False})
    r_disabled = client.get("/api/auth/me", headers=temp_headers)
    check("JWT-04", "high", "Token of deactivated user rejected", r_disabled.status_code == 401, "", f"HTTP {r_disabled.status_code}")
    client.delete(f"/api/users/{temp_id}", headers=admin_headers)

    # ---------- SQL injection probes
    sqli_payloads = ["' OR '1'='1' --", "admin'--", "\" OR 1=1 --"]
    sql_bad = []
    for p in sqli_payloads:
        r = client.post("/api/auth/login", json={"username": p, "password": p})
        if r.status_code >= 500:
            sql_bad.append(f"{p} -> HTTP {r.status_code}")
        r2 = client.get("/api/audit", headers=admin_headers, params={"action": p})
        if r2.status_code >= 500:
            sql_bad.append(f"audit action {p} -> HTTP {r2.status_code}")
        r3 = client.get("/api/alerts", headers=admin_headers, params={"status": p})
        if r3.status_code >= 500:
            sql_bad.append(f"alerts status {p} -> HTTP {r3.status_code}")
    check("INJ-01", "critical", "SQL injection probes handled without 5xx", not sql_bad, "", "; ".join(sql_bad))

    # ---------- CORS
    evil = client.options(
        "/api/nodes",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"},
    )
    evil_acao = evil.headers.get("access-control-allow-origin", "")
    check("CORS-01", "medium", "Foreign Origin not allowed by CORS", "evil.example" not in evil_acao, evil_acao or "no ACAO", evil_acao)
    good_origin = (
        "https://localhost"
        if parsed.port in (None, 443)
        else f"https://{tls_host}:{tls_port}"
    )
    good = client.options(
        "/api/nodes",
        headers={"Origin": good_origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"},
    )
    record("CORS-02", "info", "info", "CORS preflight for allowed origin", f"HTTP {good.status_code}, ACAO={good.headers.get('access-control-allow-origin', '')}")

    # ---------- stored XSS (JSON API returns data, React escapes)
    nodes = client.get("/api/nodes", headers=admin_headers).json()
    node = nodes[0]
    original = node.get("description")
    xss = '<script>alert("pt")</script><img src=x onerror=alert(1)>'
    patch = client.patch(
        f"/api/nodes/{node['id']}", headers=operator_headers, json={"description": xss}
    )
    fetched = client.get(f"/api/nodes/{node['id']}", headers=admin_headers)
    content_type = fetched.headers.get("content-type", "")
    check(
        "XSS-01", "medium",
        "Stored values returned as JSON (not HTML)",
        patch.status_code == 200 and fetched.json().get("description") == xss and "application/json" in content_type,
        "", f"HTTP {patch.status_code}, content-type={content_type}",
    )
    client.patch(f"/api/nodes/{node['id']}", headers=admin_headers, json={"description": original})
    # restore if key absent vs null
    if original is None:
        client.patch(f"/api/nodes/{node['id']}", headers=admin_headers, json={"description": None})

    # ---------- secret leakage
    nodes_raw = client.get("/api/nodes", headers=admin_headers).text
    check("LEAK-01", "high", "Node API keys are never returned by API", "api_key_enc" not in nodes_raw and "mock-core-key" not in nodes_raw and "mock-edge-key" not in nodes_raw)
    ch = client.post(
        "/api/channels", headers=admin_headers,
        json={
            "name": "pt-webhook-" + SUFFIX,
            "type": "webhook",
            "config": {"url": "https://example.com/hook", "headers": {"Authorization": "Bearer TOPSECRET-" + SUFFIX}},
        },
    )
    channel_ok = False
    if ch.status_code == 200:
        ch_id = ch.json()["id"]
        listed = client.get("/api/channels", headers=admin_headers).text
        channel_ok = "TOPSECRET" not in listed and "TOPSECRET" not in ch.text
        client.delete(f"/api/channels/{ch_id}", headers=admin_headers)
    else:
        channel_ok = False
    check("LEAK-02", "high", "Notification channel secrets are not returned by API", channel_ok)

    # ---------- backup access control + encryption at rest
    client.post(f"/api/nodes/{node['id']}/poll", headers=admin_headers)
    backup = client.post(f"/api/nodes/{node['id']}/backups", headers=operator_headers, json={})
    if backup.status_code == 200:
        bid = backup.json()["backup"]["id"]
        viewer_dl = client.get(f"/api/backups/{bid}/content", headers=viewer_headers)
        viewer_diff = client.get(f"/api/backups/{bid}/diff", headers=viewer_headers)
        operator_dl = client.get(f"/api/backups/{bid}/content", headers=operator_headers)
        check("BACKUP-01", "high", "Viewer cannot download/diff config backups", viewer_dl.status_code == 403 and viewer_diff.status_code == 403, "", f"dl={viewer_dl.status_code}, diff={viewer_diff.status_code}")
        check("BACKUP-02", "medium", "Admin/operator can download backup XML", operator_dl.status_code == 200 and "<pfsense>" in operator_dl.text)
        client.delete(f"/api/backups/{bid}", headers=operator_headers)

    # ---------- SSRF risk note (arbitrary node base_url by operator)
    record(
        "SSRF-01", "medium", "warn",
        "Operator can register a node with arbitrary URL (SSRF by design)",
        "Pfleet must connect to user-specified pfSense URLs. Restrict egress/firewall to pfSense management networks and prefer admin-only node registration.",
    )

    # cleanup
    for uid in temp_ids:
        client.delete(f"/api/users/{uid}", headers=admin_headers)

    # summary
    counts: dict[str, int] = {}
    for r in RESULTS:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("\nSUMMARY:", json.dumps(counts, ensure_ascii=False))
    failures = [r for r in RESULTS if r["status"] == "fail"]
    if failures:
        print("FAILURES:")
        for r in failures:
            print(" -", r["code"], r["title"], r["evidence"])
    out = os.environ.get("PFLEET_AUDIT_JSON")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(RESULTS, f, ensure_ascii=False, indent=2)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
