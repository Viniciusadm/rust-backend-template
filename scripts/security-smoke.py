#!/usr/bin/env python3
"""Exercise a locally built image against disposable CI infrastructure only."""
import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

image = sys.argv[1]
db = urllib.parse.urlsplit(os.environ["TEST_DATABASE_URL"])
if db.hostname not in ("127.0.0.1", "localhost"):
    raise SystemExit("smoke tests require a loopback disposable MySQL or PostgreSQL database")
connection, default_port = {"mysql": ("mysql", 3306), "postgres": ("pgsql", 5432), "postgresql": ("pgsql", 5432)}[db.scheme]
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
env = {
    "APP_ENV": "test", "HTTP_HOST": "127.0.0.1", "HTTP_PORT": str(port),
    "JWT_SECRET": secrets.token_urlsafe(32),
    "DATA_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    "DB_CONNECTION": connection, "DB_HOST": db.hostname, "DB_PORT": str(db.port or default_port),
    "DB_DATABASE": db.path.lstrip("/"), "DB_USERNAME": urllib.parse.unquote(db.username or ""),
    "DB_PASSWORD": urllib.parse.unquote(db.password or ""), "DB_TLS": "false",
    "RUN_MIGRATIONS": "false", "AUTH_RATE_LIMIT_MAX": "100", "CACHE_STORE": "database",
}
args = ["docker", "run", "--rm", "-d", "--network", "host", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--memory", "512m", "--cpus", "2", "--pids-limit", "128"]
for key, value in env.items():
    args += ["-e", f"{key}={value}"]
container = subprocess.check_output(args + [image, "serve"], text=True).strip()

def request(path, data=None, origin=None, content_type="application/json"):
    headers = {"Content-Type": content_type}
    if origin:
        headers["Origin"] = origin
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers)
    try:
        result = urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as error:
        result = error
    with result:
        body = result.read()
        assert result.headers["Cache-Control"] == "no-store"
        assert result.headers["X-Content-Type-Options"] == "nosniff"
        return result.status, body

try:
    for attempt in range(50):
        try:
            assert request("/health")[0] == 200
            break
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.2)
    else:
        raise AssertionError("container did not become healthy")
    assert request("/ready")[0] == 200
    assert request("/api/v1/auth/me")[0] == 401
    assert request("/api/v1/auth/me", origin="https://untrusted.example")[0] == 403
    assert request("/api/v1/auth/login", b"x" * 17000)[0] == 413
    assert request("/api/v1/auth/login", b"x", content_type="text/plain")[0] == 415
    email = f"{secrets.token_hex(12)}@example.com"
    registration = json.dumps({"display_name": "Smoke user", "email": email,
                               "password": secrets.token_urlsafe(32)}).encode()
    assert request("/api/v1/auth/register", registration)[0] == 202
    assert request("/api/v1/auth/register", registration)[0] == 202
    attack = json.dumps({"email": "' OR 1=1 --@example.com", "password": "attack"}).encode()
    assert request("/api/v1/auth/login", attack)[0] in (401, 422)
    user = json.loads(subprocess.check_output(["docker", "inspect", container], text=True))[0]["Config"]["User"]
    assert user == "65532:65532"
    print("Container security smoke checks passed (HTTP, DB, headers, limits, non-root).")
finally:
    subprocess.run(["docker", "stop", "--time", "5", container], check=True, stdout=subprocess.DEVNULL)
