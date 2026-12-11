"""davpn2fa-fleet — the control plane that runs N davpn2fa stacks on one
server. Flask API; bearer token; loopback by default; audit log for
every mutation; the docker daemon is the only heavyweight dependency.

Fail-loud boot (the davpn2fa philosophy, inherited):
  - FLEET_API_TOKEN required, >= 32 chars, no known defaults
  - FLEET_DATA_DIR created on boot (registry + per-stack compose dirs)
"""

import functools
import hmac
import ipaddress
import json
import os
import secrets

from flasgger import Swagger
from flask import Flask, jsonify, request, send_from_directory

from . import registry, stacks, users
from .docker_runner import DockerRunner

KNOWN_WEAK = {"change-me", "change-me-in-production", "test-token"}

# SCATOLA-style passthrough: the ONLY tenant env keys a create request
# may set (everything fleet-managed — ports, subnet, admin creds,
# API_TOKEN, FLASK_SECRET_KEY — is protected and never overridable).
PASSTHROUGH_KEYS = {
    "OPENVPN_STATIC_ROUTES",
    "OPENVPN_DNS1",
    "OPENVPN_DNS2",
    "OPENVPN_PROTO",
    "EASYRSA_KEY_SIZE",
    "EASYRSA_CA_EXPIRE",
    "EASYRSA_CERT_EXPIRE",
    "MAX_VPN_USERS",
}
FLEET_MANAGED = {
    "STACK", "VPN_PORT", "WEBAPP_PORT", "WEBAPP_BIND_ADDR", "VPN_NETWORK",
    "SERVER_IP", "ADMIN_EMAIL", "ADMIN_PASSWORD", "ADMIN_PASSWORD_HASH",
    "API_TOKEN", "FLASK_SECRET_KEY",
}


def _validate_passthrough(env):
    """Returns the cleaned passthrough dict or raises ValueError with
    an honest message. Format checks mirror davpn2fa's documented
    semantics — split-tunnel routes must be real CIDR networks (the
    appliance merely WARNS on bad ones; the fleet refuses at the edge)."""
    import ipaddress

    if env is None:
        return {}
    if not isinstance(env, dict):
        raise ValueError("env must be an object of key=value strings")
    out = {}
    for key, value in env.items():
        if key in FLEET_MANAGED:
            raise ValueError(f"'{key}' is fleet-managed and cannot be set")
        if key not in PASSTHROUGH_KEYS:
            raise ValueError(
                f"env key '{key}' is not supported — allowed: "
                + ", ".join(sorted(PASSTHROUGH_KEYS))
            )
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise ValueError(f"env '{key}' must be a string or number")
        value = str(value).strip()
        if not value or "\n" in value or len(value) > 500:
            raise ValueError(f"env '{key}' has an invalid value")
        if key == "OPENVPN_STATIC_ROUTES":
            for item in value.split(","):
                item = item.strip()
                if "/" not in item:
                    raise ValueError(
                        f"static route '{item}' is not a CIDR network — "
                        "bare IPs cannot be static routes (use x.x.x.x/prefix)"
                    )
                try:
                    net = ipaddress.ip_network(item)
                except ValueError:
                    raise ValueError(
                        f"static route '{item}' is not a valid CIDR"
                    ) from None
                if not (8 <= net.prefixlen <= 32):
                    raise ValueError(
                        f"static route '{item}': prefix must be /8../32"
                    )
        elif key == "OPENVPN_PROTO":
            if value.lower() not in ("udp", "tcp"):
                raise ValueError("OPENVPN_PROTO must be udp or tcp")
            value = value.lower()
        elif key in ("OPENVPN_DNS1", "OPENVPN_DNS2"):
            ipaddress.IPv4Address(value)  # raises on garbage
        elif key == "EASYRSA_KEY_SIZE" and value not in ("2048", "3072", "4096"):
            raise ValueError("EASYRSA_KEY_SIZE must be 2048, 3072 or 4096")
        elif key in ("EASYRSA_CA_EXPIRE", "EASYRSA_CERT_EXPIRE"):
            if not value.isdigit() or int(value) < 1:
                raise ValueError(f"env '{key}' must be a positive integer")
        elif key == "MAX_VPN_USERS":
            if not value.isdigit():
                raise ValueError(
                    "MAX_VPN_USERS must be a non-negative integer"
                )
        out[key] = value
    return out


def _resolve_max_users(body, passthrough):
    """First-class max_users with env.MAX_VPN_USERS compatibility.

    Returns the quota to persist on the stack. An explicit max_users
    wins over the plan-less default (0 = unlimited); when both forms
    are supplied they must agree. The value is mirrored into the
    passthrough env so the tenant .env and compose receive it.
    """
    has_field = "max_users" in body
    env_value = passthrough.get("MAX_VPN_USERS")
    if has_field:
        value = body.get("max_users")
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ValueError("max_users must be a non-negative integer")
        if env_value is not None and env_value != str(value):
            raise ValueError(
                "max_users conflicts with env.MAX_VPN_USERS"
            )
        max_users = value
    elif env_value is not None:
        max_users = int(env_value)
    else:
        max_users = 0
    if has_field or env_value is not None:
        passthrough["MAX_VPN_USERS"] = str(max_users)
    return max_users


TOKEN_MIN_LEN = 32


def _validate_webapp_bind_addr(value):
    """The node-level webapp bind must be a literal IPv4 address.

    It lands in a docker compose port mapping, so hostnames, host:port
    pairs and empty values are refused at boot instead of producing a
    surprising publish (or a compose parse failure at first create).
    """
    if not isinstance(value, str):
        raise RuntimeError(
            "FLEET_WEBAPP_BIND_ADDR must be a literal IPv4 address"
        )
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise RuntimeError(
            "FLEET_WEBAPP_BIND_ADDR must be a literal IPv4 address "
            "(e.g. 127.0.0.1 or 0.0.0.0)"
        ) from None
    return value


def _err(msg: str, code: int):
    return jsonify(error=msg), code


def create_app(config_overrides=None):
    app = Flask(__name__)
    app.config["SWAGGER"] = {
        "title": "davpn2fa-fleet",
        "uiversion": 3,
    }
    Swagger(app, template={
        "swagger": "2.0",
        "info": {
            "title": "davpn2fa-fleet",
            "version": "0.1.0",
            "description": (
                "Control plane for N davpn2fa stacks on one server. "
                "Bearer token on everything but /healthz. Tenant stacks "
                "pull the published multi-arch images from GHCR."
            ),
        },
        "securityDefinitions": {
            "bearerAuth": {
                "type": "apiKey",
                "name": "Authorization",
                "in": "header",
                "description": "Authorization: Bearer <FLEET_API_TOKEN>",
            }
        },
        "basePath": "/",
    })
    app.config.update(
        FLEET_API_TOKEN=os.environ.get("FLEET_API_TOKEN", ""),
        FLEET_DATA_DIR=os.environ.get(
            "FLEET_DATA_DIR", os.path.join(os.getcwd(), "data")
        ),
        OPENVPN_SERVER_IP=os.environ.get("OPENVPN_SERVER_IP", ""),
        FLEET_WEBAPP_BIND_ADDR=os.environ.get(
            "FLEET_WEBAPP_BIND_ADDR", "127.0.0.1"
        ),
        FLEET_PROVISION_SYNC=os.environ.get("FLEET_PROVISION_SYNC", "") == "1",
        FLEET_INIT_PKI_TIMEOUT=int(
            os.environ.get("FLEET_INIT_PKI_TIMEOUT", "1800")
        ),
    )
    if config_overrides:
        app.config.update(config_overrides)

    _validate_webapp_bind_addr(app.config["FLEET_WEBAPP_BIND_ADDR"])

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

    # the console: a single self-contained page (no CDN, no build);
    # it stores the token client-side and calls the API with it
    @app.get("/")
    def ui():
        return send_from_directory(
            os.path.join(os.path.dirname(__file__), "static"), "index.html"
        )

    @app.get("/favicon.svg")
    def favicon_svg():
        # the maintainer's vpn logo (shield + interlocked 2FA rings);
        # open on purpose — it is an icon, not data
        return send_from_directory(
            os.path.join(os.path.dirname(__file__), "static"),
            "favicon.svg", mimetype="image/svg+xml",
        )

    @app.get("/favicon.ico")
    def favicon_ico():
        # legacy probes hit this path; serve the same SVG — the 404
        # noise in the logs was the bug
        return send_from_directory(
            os.path.join(os.path.dirname(__file__), "static"),
            "favicon.svg", mimetype="image/svg+xml",
        )

    @app.get("/healthz")
    def healthz():
        """Fleet health + stack count (open, no token)
        ---
        tags: [meta]
        responses:
          200:
            description: fleet alive
        """
        n = len(registry.list_all(conn))
        return jsonify(status="ok", stacks=n)

    @app.post("/stacks")
    @require_token
    def create_stack():
        """Provision a new davpn2fa stack (ports+subnet allocated, PKI
        initialised automatically). Admin credentials are returned ONCE.
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - in: body
            name: body
            required: true
            schema:
              type: object
              required: [name]
              properties:
                name:
                  type: string
                  example: alfa
                  description: "[a-z0-9-]{3,24}, dns-safe"
                webapp:
                  type: boolean
                  default: true
                  description: "include the davpn2fa-webapp admin UI container (false = pure VPN tenant, managed via the fleet API)"
                max_users:
                  type: integer
                  minimum: 0
                  default: 0
                  description: "Maximum non-revoked VPN users (valid + expired). 0 = unlimited. Overrides env.MAX_VPN_USERS."
                env:
                  type: object
                  description: "passthrough options (OPENVPN_STATIC_ROUTES, DNS, PROTO, EASYRSA_*) — fleet-managed keys are rejected"
        responses:
          200: {description: provisioned — credentials in the body, show once}
          400: {description: invalid name}
          409: {description: name taken, or fleet cap (20) reached}
          502: {description: a docker step failed (stderr tail included)}
        """
        body = request.get_json(silent=True) or {}
        try:
            name = registry.validate_name(body.get("name", ""))
        except ValueError as exc:
            return _err(str(exc), 400)
        server_ip = app.config.get("OPENVPN_SERVER_IP") or ""
        if not server_ip:
            # required at the point of use: without it client profiles
            # would depend on the tenant container's outbound ipify —
            # a gamble the fleet does not take (fail loudly instead)
            return _err(
                "OPENVPN_SERVER_IP is not configured: set it in the "
                "fleet .env (the public IP clients will connect to)",
                400,
            )
        try:
            passthrough = _validate_passthrough(body.get("env"))
            with_webapp = body.get("webapp", True)
            if not isinstance(with_webapp, bool):
                raise ValueError("webapp must be a boolean (true/false)")
            max_users = _resolve_max_users(body, passthrough)
            alloc = registry.allocate(
                conn, name, with_webapp=with_webapp, max_users=max_users
            )
        except (ValueError, RuntimeError) as exc:
            return _err(str(exc), 400 if isinstance(exc, ValueError) else 409)
        if app.config.get("FLEET_PROVISION_SYNC"):
            # compatibility mode: provisioning inline, credentials in the
            # response (the pre-async behaviour; tests use it too)
            return run_or_fail(
                stacks.create, conn, runner(), app.config["FLEET_DATA_DIR"],
                name, alloc, server_ip, passthrough, with_webapp,
                webapp_bind_addr=app.config["FLEET_WEBAPP_BIND_ADDR"],
            )
        return jsonify(stacks.start_provisioning(
            runner(), app.config["FLEET_DATA_DIR"], name, alloc,
            server_ip, passthrough, with_webapp,
            init_pki_timeout=app.config["FLEET_INIT_PKI_TIMEOUT"],
            webapp_bind_addr=app.config["FLEET_WEBAPP_BIND_ADDR"],
        )), 202

    def _stack_or_404(name):
        st = registry.get(conn, name)
        if st is None:
            return None
        return st

    @app.get("/stacks")
    @require_token
    def list_stacks():
        """List all stacks with allocations and status
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        responses:
          200: {description: the registry rows}
        """
        rows = registry.list_all(conn)
        for row in rows:
            row["static_routes"] = stacks.read_static_routes(
                app.config["FLEET_DATA_DIR"], row["name"]
            )
            row["max_users"] = stacks.read_max_users(
                app.config["FLEET_DATA_DIR"],
                row["name"],
                row.get("max_users"),
            )
        return jsonify(stacks=rows)

    @app.get("/stacks/<name>")
    @require_token
    def get_stack(name):
        """One stack's registry row
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: the row}
          404: {description: no such stack}
        """
        st = _stack_or_404(name)
        if st is None:
            return _err("no such stack", 404)
        st["static_routes"] = stacks.read_static_routes(
            app.config["FLEET_DATA_DIR"], name
        )
        st["max_users"] = stacks.read_max_users(
            app.config["FLEET_DATA_DIR"], name, st.get("max_users")
        )
        return jsonify(st)

    @app.post("/stacks/<name>/max_users")
    @require_token
    def set_stack_max_users(name):
        """Change the VPN user quota of an existing stack.
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
          - in: body
            name: body
            required: true
            schema:
              type: object
              required: [max_users]
              properties:
                max_users:
                  type: integer
                  minimum: 0
                  description: "0 = unlimited"
        responses:
          200: {description: quota updated and applied}
          400: {description: invalid max_users}
          404: {description: no such stack}
          409: {description: stack is not running}
          502: {description: docker failed}
        """
        st = _stack_or_404(name)
        if st is None:
            return _err("no such stack", 404)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _err("JSON body must be an object", 400)
        unknown = sorted(set(body) - {"max_users"})
        if unknown:
            return _err(
                f"unknown field(s): {', '.join(unknown)}", 400
            )
        value = body.get("max_users")
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            return _err("max_users must be a non-negative integer", 400)
        if st["status"] != "running":
            return _err("stack is not running", 409)

        data_dir = app.config["FLEET_DATA_DIR"]
        stacks.write_max_users(data_dir, name, value)
        registry.set_max_users(conn, name, value)
        try:
            proc = runner().compose(
                name,
                "--project-directory",
                stacks.stack_dir(data_dir, name),
                "up",
                "-d",
            )
        except RuntimeError as exc:
            return _err(str(exc), 502)
        if proc.returncode != 0:
            return _err(
                "docker up failed: " + (proc.stderr or proc.stdout or "")[-400:],
                502,
            )
        return jsonify(name=name, max_users=value, status="updated")

    @app.get("/stacks/<name>/credentials")
    @require_token
    def stack_credentials(name):
        """Show-ONCE admin credentials (fetched after provisioning)
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: the credentials — first fetch only}
          404: {description: no such stack / vpn-only / already revealed}
          409: {description: stack not running (yet)}
        """
        st = _stack_or_404(name)
        if st is None:
            return _err("no such stack", 404)
        if st["status"] != "running":
            return _err(
                f"stack is '{st['status']}' — credentials are available "
                "only once the stack is running", 409
            )
        if not st["webapp"]:
            return _err("vpn-only stack — there are no webapp credentials", 404)
        if st["creds_revealed"]:
            return _err(
                "credentials already revealed — shown once, not stored "
                "in plaintext; reset by recreating the stack", 410
            )
        cpath = os.path.join(
            stacks.stack_dir(app.config["FLEET_DATA_DIR"], name),
            stacks.CREDS_FILE,
        )
        if not os.path.exists(cpath):
            return _err("credentials file missing", 404)
        with open(cpath) as fh:
            data = json.load(fh)
        registry.mark_credentials_revealed(conn, name)
        os.remove(cpath)  # plaintext gone at first fetch
        return jsonify(data)

    @app.get("/stacks/<name>/provision")
    @require_token
    def stack_provision_log(name):
        """The provisioning log (init-pki output streamed live)
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: provisioning log text}
          404: {description: no such stack or no provisioning ran}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        ppath = os.path.join(
            stacks.stack_dir(app.config["FLEET_DATA_DIR"], name),
            stacks.PROVISION_LOG,
        )
        if not os.path.exists(ppath):
            return _err("no provisioning log for this stack", 404)
        with open(ppath) as fh:
            resp = app.response_class(fh.read(), mimetype="text/plain")
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/stacks/<name>/logs")
    @require_token
    def stack_logs(name):
        """Last 200 log lines of the stack's containers (openvpn + webapp)
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: log text}
          404: {description: no such stack}
          502: {description: docker failed}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        d = stacks.stack_dir(app.config["FLEET_DATA_DIR"], name)
        proc = runner().compose(
            name, "--project-directory", d,
            "logs", "--tail", "200", "--timestamps",
        )
        if proc.returncode != 0:
            return _err(
                f"logs failed: {(proc.stderr or proc.stdout or '')[-400:]}", 502
            )
        resp = app.response_class(proc.stdout or "", mimetype="text/plain")
        resp.headers["Cache-Control"] = "no-store"
        return resp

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
        """docker compose up -d
        ---
        tags: [lifecycle]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: running}
          404: {description: no such stack}
          502: {description: docker failed}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(stacks.lifecycle, conn, runner(),
                         app.config["FLEET_DATA_DIR"], name, "start")

    @app.post("/stacks/<name>/stop")
    @require_token
    def stop_stack(name):
        """docker compose stop
        ---
        tags: [lifecycle]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: stopped}
          404: {description: no such stack}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(stacks.lifecycle, conn, runner(),
                         app.config["FLEET_DATA_DIR"], name, "stop")

    @app.post("/stacks/<name>/restart")
    @require_token
    def restart_stack(name):
        """docker compose restart
        ---
        tags: [lifecycle]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: restarted}
          404: {description: no such stack}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(stacks.lifecycle, conn, runner(),
                         app.config["FLEET_DATA_DIR"], name, "restart")

    @app.post("/stacks/<name>/update")
    @require_token
    def update_stack(name):
        """compose pull + up -d — refresh the tenant to the newest GHCR images
        ---
        tags: [lifecycle]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: updated}
          404: {description: no such stack}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return _run_json(
            stacks.update, conn, runner(), app.config["FLEET_DATA_DIR"], name
        )

    @app.delete("/stacks/<name>")
    @require_token
    def remove_stack(name):
        """Remove the stack. ?purge=true also DELETES volumes (PKI + TOTP
        seeds — irreversible).
        ---
        tags: [stacks]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
          - {in: query, name: purge, type: boolean, required: false}
        responses:
          200: {description: removed (volumes_purged reported)}
          404: {description: no such stack}
        """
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
        """add-user inside the tenant's openvpn container
        ---
        tags: [users]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
          - in: body
            name: body
            required: true
            schema:
              type: object
              required: [username]
              properties:
                username: {type: string, example: alice}
                totp: {type: boolean, default: true}
        responses:
          200: {description: user added}
          400: {description: "invalid username ([a-zA-Z0-9_-]{1,32})"}
          404: {description: no such stack}
          502: {description: add-user failed}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        body = request.get_json(silent=True) or {}
        return run_or_fail(
            users.add_user, conn, runner(), name,
            body.get("username", ""), bool(body.get("totp", True)),
            app.config.get("OPENVPN_SERVER_IP") or None,
        )

    @app.get("/stacks/<name>/users")
    @require_token
    def list_users(name):
        """list-users --json from the tenant container
        ---
        tags: [users]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
        responses:
          200: {description: [{username, cert, totp, expires}]}
          404: {description: no such stack}
          502: {description: image without the --json flag, or docker failed}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return run_or_fail(users.list_users, conn, runner(), name)

    @app.delete("/stacks/<name>/users/<username>")
    @require_token
    def revoke_user(name, username):
        """revoke-user inside the tenant container
        ---
        tags: [users]
        security:
          - bearerAuth: []
        parameters:
          - {in: path, name: name, required: true, type: string}
          - {in: path, name: username, required: true, type: string}
        responses:
          200: {description: revoked}
          400: {description: invalid username}
          404: {description: no such stack}
          502: {description: revoke-user failed}
        """
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        return run_or_fail(users.revoke_user, conn, runner(), name, username)

    @app.get("/stacks/<name>/users/<username>/ovpn")
    @require_token
    def user_ovpn(name, username):
        if _stack_or_404(name) is None:
            return _err("no such stack", 404)
        try:
            content = users.user_ovpn(conn, runner(), name, username)
        except ValueError as exc:
            return _err(str(exc), 400)
        except FileNotFoundError as exc:
            return _err(str(exc), 404)
        except RuntimeError as exc:
            return _err(str(exc), 502)
        resp = app.response_class(content, mimetype="application/x-openvpn-profile")
        resp.headers["Content-Disposition"] = (
            f'attachment; filename="{username}.ovpn"'
        )
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/stacks/<name>/users/<username>/qr.png")
    @require_token
    def user_qr(name, username):
        """TOTP QR for a user — PNG image + X-Otpauth-URI header
        ---
        tags: [users]
        security:
          - bearerAuth: []
        produces: [image/png]
        parameters:
          - {in: path, name: name, required: true, type: string}
          - {in: path, name: username, required: true, type: string}
        responses:
          200: {description: the QR (PNG)}
          404: {description: no such stack, or user has no TOTP}
          502: {description: docker failed}
        """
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
