"""davpn2fa-fleet — the control plane that runs N davpn2fa stacks on one
server. Flask API; bearer token; loopback by default; audit log for
every mutation; the docker daemon is the only heavyweight dependency.

Fail-loud boot (the davpn2fa philosophy, inherited):
  - FLEET_API_TOKEN required, >= 32 chars, no known defaults
  - FLEET_DATA_DIR created on boot (registry + per-stack compose dirs)
"""

import functools
import hmac
import os
import secrets

from flask import Flask, jsonify, request

from . import registry, stacks, users
from .docker_runner import DockerRunner

KNOWN_WEAK = {"change-me", "change-me-in-production", "test-token"}
TOKEN_MIN_LEN = 32


def _err(msg: str, code: int):
    return jsonify(error=msg), code


def create_app(config_overrides=None):
    app = Flask(__name__)
    app.config.update(
        FLEET_API_TOKEN=os.environ.get("FLEET_API_TOKEN", ""),
        FLEET_DATA_DIR=os.environ.get(
            "FLEET_DATA_DIR", os.path.join(os.getcwd(), "data")
        ),
        OPENVPN_SERVER_IP=os.environ.get("OPENVPN_SERVER_IP", ""),
    )
    if config_overrides:
        app.config.update(config_overrides)

    token = app.config.get("FLEET_API_TOKEN") or ""
    if (
        len(token) < TOKEN_MIN_LEN
        or token in KNOWN_WEAK
        or token == secrets.token_hex(16)  # never true — placeholder guard
    ):
        raise RuntimeError(
            "FLEET_API_TOKEN is missing, too short (<32 chars) or a known "
            "default — this API controls containers and PKI; it boots only "
            "with a strong token: python -c "
            "\"import secrets; print(secrets.token_hex(32))\""
        )

    os.makedirs(app.config["FLEET_DATA_DIR"], exist_ok=True)
    conn = registry.connect(app.config["FLEET_DATA_DIR"])
    app.config["FLEET_CONN"] = conn

    # production wiring: the REAL runner (tests may override extensions
    # with a fake — but the app must never boot without one registered)
    app.extensions["fleet_runner"] = DockerRunner()

    def require_token(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            supplied = request.headers.get("Authorization", "")
            ok = supplied.startswith("Bearer ") and hmac.compare_digest(
                supplied[7:].encode("utf-8", "surrogatepass"),
                token.encode("utf-8", "surrogatepass"),
            )
            if not ok:
                return _err("unauthorized", 401)
            return fn(*a, **kw)

        return wrapper

    def run_or_fail(fn, *a, **kw):
        """Wrap fleet operations: ValueError -> 400, FileNotFoundError ->
        404, RuntimeError (docker/registry) -> 502 with the honest tail."""
        try:
            return fn(*a, **kw)
        except ValueError as exc:
            return _err(str(exc), 400)
        except FileNotFoundError as exc:
            return _err(str(exc), 404)
        except RuntimeError as exc:
            return _err(str(exc), 502)

    @app.get("/healthz")
    def healthz():
        n = len(registry.list_all(conn))
        return jsonify(status="ok", stacks=n)

    @app.post("/stacks")
    @require_token
    def create_stack():
        body = request.get_json(silent=True) or {}
        try:
            name = registry.validate_name(body.get("name", ""))
        except ValueError as exc:
            return _err(str(exc), 400)
        try:
            alloc = registry.allocate(conn, name)
        except RuntimeError as exc:
            return _err(str(exc), 409)
        return run_or_fail(
            stacks.create, conn, runner(), app.config["FLEET_DATA_DIR"],
            name, alloc, app.config.get("OPENVPN_SERVER_IP", ""),
        )

    def _stack_or_404(name):
        st = registry.get(conn, name)
        if st is None:
            return None
        return st

    @app.get("/stacks")
    @require_token
    def list_stacks():
        return jsonify(stacks=registry.list_all(conn))

    @app.get("/stacks/<name>")
    @require_token
    def get_stack(name):
        st = _stack_or_404(name)
        return (
            jsonify(st) if st else _err("no such stack", 404)
        )

    def _simple_action(name, action, new_status=None):
        st = _stack_or_404(name)
        if st is None:
            return _err("no such stack", 404)
        return run_or_fail(
            _do_lifecycle, name, action, new_status
        )

    def _do_lifecycle(name, action, new_status):
        return stacks.lifecycle(
            conn, runner(), app.config["FLEET_DATA_DIR"], name, action
        )

    def _run_json(fn, *a, **kw):
        out = run_or_fail(fn, *a, **kw)
        if isinstance(out, tuple):
            return out
        if out is None:
            return jsonify(status="ok")
        return jsonify(out)

    @app.post("/stacks/<name>/start")
    @require_token
    def start_stack(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(stacks.lifecycle, conn, runner(),
                         app.config["FLEET_DATA_DIR"], name, "start")

    @app.post("/stacks/<name>/stop")
    @require_token
    def stop_stack(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(stacks.lifecycle, conn, runner(),
                         app.config["FLEET_DATA_DIR"], name, "stop")

    @app.post("/stacks/<name>/restart")
    @require_token
    def restart_stack(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(stacks.lifecycle, conn, runner(),
                         app.config["FLEET_DATA_DIR"], name, "restart")

    @app.post("/stacks/<name>/update")
    @require_token
    def update_stack(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(
            stacks.update, conn, runner(), app.config["FLEET_DATA_DIR"], name
        )

    @app.delete("/stacks/<name>")
    @require_token
    def remove_stack(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        purge = request.args.get("purge", "false").lower() == "true"
        out = run_or_fail(
            stacks.remove, conn, runner(), app.config["FLEET_DATA_DIR"],
            name, purge,
        )
        if isinstance(out, tuple):
            return out
        return jsonify(out if out else {"name": name, "deleted": True,
                                        "volumes_purged": purge})

    @app.post("/stacks/<name>/users")
    @require_token
    def add_user(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        body = request.get_json(silent=True) or {}
        return run_or_fail(
            users.add_user, conn, runner(), name,
            body.get("username", ""), bool(body.get("totp", True)),
        )

    @app.get("/stacks/<name>/users")
    @require_token
    def list_users(name):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return run_or_fail(users.list_users, conn, runner(), name)

    @app.delete("/stacks/<name>/users/<username>")
    @require_token
    def revoke_user(name, username):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return run_or_fail(users.revoke_user, conn, runner(), name, username)

    @app.get("/stacks/<name>/users/<username>/qr.png")
    @require_token
    def user_qr(name, username):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        try:
            png, uri = users.user_qr(conn, runner(), name, username)
        except ValueError as exc:
            return _err(str(exc), 400)
        except FileNotFoundError as exc:
            return _err(str(exc), 404)
        except RuntimeError as exc:
            return _err(str(exc), 502)
        resp = app.response_class(png, mimetype="image/png")
        resp.headers["X-Otpauth-URI"] = uri
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def runner():
        # one runner per request keeps tests honest: the fake never
        # leaks state across requests
        return app.extensions["fleet_runner"]

    return app
