"""Stack lifecycle — compose project per tenant.

Every davpn2fa stack on the host is ONE compose project: its own name,
ports, tunnel subnet and volumes (compose prefixes resources with the
project name, so nothing collides). The tenant compose pulls the
PUBLISHED multi-arch images from GHCR — no builds here, ever.

Credentials are minted by the fleet (locked decision #1): admin
password shown ONCE in the create response, only its werkzeug hash
ever lands in the tenant .env — single-quoted, per the compose
$-interpolation lesson baked into davpn2fa.
"""

import json
import os
import threading
import secrets

from werkzeug.security import generate_password_hash

from . import registry

# BARE network — the appliance contract: OPENVPN_NETWORK carries the
# address only; the entrypoint appends the /24 itself (live fleet bug:
# writing '10.8.0.0/24' here made the entrypoint build '10.8.0.0/24/24'
# — an invalid spec that BOTH iptables backends refuse)
VPN_NETWORK_FMT = "10.{n}.0.0"

OPENVPN_SERVICE = """\
  openvpn:
    image: ghcr.io/funkysys-org/davpn2fa:latest
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
      - NET_RAW
    sysctls:
      net.ipv4.ip_forward: "1"
    devices:
      - /dev/net/tun:/dev/net/tun
    ports:
      - "${{VPN_PORT}}:${{VPN_PORT}}/udp"
    volumes:
      - openvpn-data:/etc/openvpn/data
    environment:
      OPENVPN_SERVER_IP: "${{SERVER_IP}}"
      OPENVPN_PORT: "${{VPN_PORT}}"
      OPENVPN_NETWORK: "${{VPN_NETWORK}}"
      OPENVPN_NETMASK: "255.255.255.0"
      OPENVPN_DNS1: "${{OPENVPN_DNS1:-1.1.1.1}}"
      OPENVPN_DNS2: "${{OPENVPN_DNS2:-8.8.4.4}}"
      OPENVPN_PROTO: "${{OPENVPN_PROTO:-udp}}"
      OPENVPN_STATIC_ROUTES: "${{OPENVPN_STATIC_ROUTES:-}}"
      EASYRSA_KEY_SIZE: "${{EASYRSA_KEY_SIZE:-4096}}"
      EASYRSA_CA_EXPIRE: "${{EASYRSA_CA_EXPIRE:-3650}}"
      EASYRSA_CERT_EXPIRE: "${{EASYRSA_CERT_EXPIRE:-825}}"
      MAX_VPN_USERS: "${{MAX_VPN_USERS:-0}}"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
"""

WEBAPP_SERVICE = """\
  webapp:
    image: ghcr.io/funkysys-org/davpn2fa-webapp:latest
    restart: unless-stopped
    ports:
      # admin UI bind is node-configured (loopback by default). Any
      # non-loopback bind REQUIRES a firewall blocking public access.
      - "{WEBAPP_BIND_ADDR}:${{WEBAPP_PORT}}:5000"
    volumes:
      - openvpn-data:/etc/openvpn/data
    environment:
      ADMIN_EMAIL: "${{ADMIN_EMAIL}}"
      ADMIN_PASSWORD_HASH: "${{ADMIN_PASSWORD_HASH}}"
      API_TOKEN: "${{API_TOKEN}}"
      FLASK_SECRET_KEY: "${{FLASK_SECRET_KEY}}"
      MAX_VPN_USERS: "${{MAX_VPN_USERS:-0}}"
      OPENVPN_SERVER_IP: "${{SERVER_IP}}"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
"""

VOLUMES_BLOCK = "volumes:\n  openvpn-data:\n"


def render_compose(creds: dict, with_webapp: bool,
                   webapp_bind_addr: str = "127.0.0.1") -> str:
    """Tenant compose: the openvpn data plane ALWAYS; the admin webapp
    only when the stack was created with it (webapp=false = a pure VPN
    tenant managed through the fleet API)."""
    parts = ["services:", OPENVPN_SERVICE.format(**creds)]
    if with_webapp:
        fmt = dict(creds, WEBAPP_BIND_ADDR=webapp_bind_addr)
        parts.append(WEBAPP_SERVICE.format(**fmt))
    parts.append("volumes:\n  openvpn-data:")
    return "\n\n".join(parts) + "\n"


def stack_dir(data_dir: str, name: str) -> str:
    return os.path.join(data_dir, "stacks", name)


def _write_env(path: str, creds: dict):
    lines = []
    for k, v in creds.items():
        # single-quote everything: compose v2 interpolates $ inside
        # double-quoted values — the scrypt-hash lesson, applied here
        v = str(v).replace("'", "'\\''")
        lines.append(f"{k}='{v}'")
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)


def mint_credentials(name: str, alloc: dict, server_ip: str,
                     passthrough: dict | None = None,
                     with_webapp: bool = True) -> dict:
    password = secrets.token_urlsafe(14)
    creds = {
        "STACK": name,
        "VPN_PORT": alloc["vpn_port"],
        "WEBAPP_PORT": alloc["web_port"],
        "VPN_NETWORK": VPN_NETWORK_FMT.format(n=alloc["subnet_n"]),
        "SERVER_IP": server_ip,
    }
    if with_webapp:
        creds.update({
            "ADMIN_EMAIL": f"admin@{name}.fleet",
            "ADMIN_PASSWORD": password,  # plaintext ONLY for show-once
            "ADMIN_PASSWORD_HASH": generate_password_hash(password),
            "API_TOKEN": secrets.token_hex(32),
            "FLASK_SECRET_KEY": secrets.token_urlsafe(48),
        })
    creds.update(passthrough or {})
    return creds


def _compose_cmd(runner, name: str, data_dir: str, *args: str):
    d = stack_dir(data_dir, name)
    return runner.compose(name, "--project-directory", d, *args)


PROVISION_LOG = "provision.log"
CREDS_FILE = "credentials.json"


def _write_provision_files(data_dir, name, creds, with_webapp, alloc,
                           webapp_bind_addr="127.0.0.1"):
    """Compose + tenant .env + the show-once credentials file (0600,
    deleted at first fetch)."""
    env_vars = dict(creds)
    if not with_webapp:
        for k in ("ADMIN_EMAIL", "ADMIN_PASSWORD", "ADMIN_PASSWORD_HASH",
                  "API_TOKEN", "FLASK_SECRET_KEY"):
            env_vars.pop(k, None)
    d = stack_dir(data_dir, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "docker-compose.yml"), "w") as fh:
        fh.write(render_compose(creds, with_webapp, webapp_bind_addr))
    _write_env(os.path.join(d, ".env"), env_vars)
    if with_webapp:
        cpath = os.path.join(d, CREDS_FILE)
        with open(cpath, "w") as fh:
            json.dump({
                "admin_email": creds["ADMIN_EMAIL"],
                "admin_password": creds["ADMIN_PASSWORD"],
                "admin_ui": f"http://127.0.0.1:{alloc['web_port']}",
            }, fh)
        os.chmod(cpath, 0o600)
    return d


def _provision_thread(runner, data_dir, name, alloc, server_ip,
                      passthrough, with_webapp, init_pki_timeout):
    """The background worker: own sqlite connection (threads never
    share one), every step streamed into the provision log."""
    conn = registry.connect(data_dir)
    d = stack_dir(data_dir, name)
    log_path = os.path.join(d, PROVISION_LOG)

    def log(line: str):
        with open(log_path, "a") as fh:
            fh.write(line + "\n")

    try:
        log(f"[provision] start — {name} "
            f"(webapp={'yes' if with_webapp else 'no'})")
        steps = (
            ("up", ["up", "-d"], None),
            # the LONG pole: RSA-4096 CA + gen-dh; configurable via
            # FLEET_INIT_PKI_TIMEOUT (default 1800s)
            ("init-pki", ["exec", "-T", "openvpn", "init-pki"],
             init_pki_timeout),
            ("restart", ["restart"], None),
            ("verify-pki", ["exec", "-T", "openvpn", "test", "-f",
                            "/etc/openvpn/data/pki/ca.crt"], None),
        )
        for step_name, args, timeout in steps:
            log(f"[{step_name}] start")
            argv = ["docker", "compose", "-p", name,
                    "--project-directory", d, *args]
            if step_name == "init-pki":
                proc = runner.stream(
                    argv, lambda line: log("  " + line), timeout=timeout
                )
            else:
                proc = runner.compose(name, "--project-directory", d,
                                      *args, timeout=timeout)
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "")[-400:]
                log(f"[{step_name}] FAILED: {detail}")
                raise RuntimeError(
                    f"docker step '{step_name}' failed: {detail}"
                )
            log(f"[{step_name}] done")
        registry.set_status(conn, name, "running")
        log("[provision] done — stack running")
    except Exception as exc:  # noqa: BLE001 — the thread is the last resort
        registry.set_status(conn, name, "error", last_error=str(exc)[:400])
        log(f"[provision] FAILED: {exc}")
    finally:
        conn.close()


def start_provisioning(runner, data_dir: str, name: str, alloc: dict,
                       server_ip: str, passthrough: dict | None = None,
                       with_webapp: bool = True,
                       init_pki_timeout: int = None,
                       webapp_bind_addr: str = "127.0.0.1") -> dict:
    """Async provisioning: files + show-once credentials NOW, the docker
    choreography in a background thread, 202 payload back. Progress
    streams into the stack's provision.log; the status walks
    provisioning -> running | error(+last_error)."""
    creds = mint_credentials(name, alloc, server_ip, passthrough,
                             with_webapp=with_webapp)
    _write_provision_files(data_dir, name, creds, with_webapp, alloc,
                           webapp_bind_addr)
    t = threading.Thread(
        target=_provision_thread,
        args=(runner, data_dir, name, alloc, server_ip, passthrough,
              with_webapp, init_pki_timeout),
        daemon=True, name=f"provision-{name}",
    )
    t.start()
    return {
        "name": name,
        "status": "provisioning",
        "webapp": with_webapp,
        "vpn_endpoint": f"{server_ip or '<server-ip>'}:{alloc['vpn_port']}/udp",
        "subnet": f"{VPN_NETWORK_FMT.format(n=alloc['subnet_n'])}/24",
        "max_users": alloc.get("max_users", 0),
        "env_applied": dict(passthrough or {}),
        "note": ("provisioning runs in the background — poll "
                 "GET /stacks/<name>; fetch the show-once credentials "
                 "from /stacks/<name>/credentials once running"),
    }


def create(conn, runner, data_dir: str, name: str, alloc: dict,
           server_ip: str, passthrough: dict | None = None,
           with_webapp: bool = True,
           webapp_bind_addr: str = "127.0.0.1") -> dict:
    """Provision a tenant: files -> up -> init-pki -> restart -> running.

    Any docker failure marks the stack 'error' in the registry and
    surfaces the daemon's stderr — never a silent half-created stack.
    """
    creds = mint_credentials(name, alloc, server_ip, passthrough,
                             with_webapp=with_webapp)
    env_vars = dict(creds)
    if not with_webapp:
        for k in ("ADMIN_EMAIL", "ADMIN_PASSWORD", "ADMIN_PASSWORD_HASH",
                  "API_TOKEN", "FLASK_SECRET_KEY"):
            env_vars.pop(k, None)
    d = stack_dir(data_dir, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "docker-compose.yml"), "w") as fh:
        fh.write(render_compose(creds, with_webapp, webapp_bind_addr))
    _write_env(os.path.join(d, ".env"), env_vars)

    # the verify step makes "init-pki ran properly" a FLEET-verified
    # property (the maintainer once had to check ca.crt by hand): after
    # the restart the CA must exist on the volume, or the create fails
    # honestly with the stack marked error.
    steps = (
        ("up", ["up", "-d"], None),
        # LONG timeout: RSA-4096 CA + gen-dh can take minutes on a
        # modest VPS
        ("init-pki", ["exec", "-T", "openvpn", "init-pki"],
         runner.LONG_TIMEOUT),
        ("restart", ["restart"], None),
        ("verify-pki",
         ["exec", "-T", "openvpn", "test", "-f",
          "/etc/openvpn/data/pki/ca.crt"], None),
    )
    for step_name, args, timeout in steps:
        proc = runner.compose(name, "--project-directory", d, *args,
                              timeout=timeout)
        if proc.returncode != 0:
            registry.set_status(conn, name, "error")
            raise RuntimeError(
                f"docker step '{step_name}' failed: "
                f"{(proc.stderr or proc.stdout)[-400:]}"
            )
    registry.set_status(conn, name, "running")

    out = {
        "name": name,
        "status": "running",
        "webapp": with_webapp,
        "vpn_endpoint": f"{server_ip or '<server-ip>'}:{alloc['vpn_port']}/udp",
        "subnet": f"{VPN_NETWORK_FMT.format(n=alloc['subnet_n'])}/24",
        "max_users": alloc.get("max_users", 0),
        "env_applied": dict(passthrough or {}),
    }
    if with_webapp:
        out["admin_ui"] = f"http://127.0.0.1:{alloc['web_port']}"
        out["admin_email"] = creds["ADMIN_EMAIL"]
        out["admin_password"] = creds["ADMIN_PASSWORD"]  # show ONCE
        out["note"] = (
            "store the password now — it is not retrievable from the fleet"
        )
    else:
        out["note"] = (
            "no admin webapp: manage users of this stack through the fleet API"
        )
    return out


def lifecycle(conn, runner, data_dir: str, name: str, action: str) -> None:
    """start/stop/restart — validated by the route, executed here."""
    actions = {"start": ["up", "-d"], "stop": ["stop"], "restart": ["restart"]}
    proc = _compose_cmd(runner, name, data_dir, *actions[action])
    if proc.returncode != 0:
        raise RuntimeError(f"docker {action} failed: {(proc.stderr or '')[-400:]}")
    status = "running" if action != "stop" else "stopped"
    registry.set_status(conn, name, status)
    return {"name": name, "status": status}


def remove(conn, runner, data_dir: str, name: str, purge: bool) -> None:
    """Stop and remove the project; purge also deletes the volumes
    (PKI + TOTP seeds — irreversible, the route demands explicit opt-in)."""
    args = ["down"]
    if purge:
        args.append("-v")
    proc = _compose_cmd(runner, name, data_dir, *args)
    if proc.returncode != 0:
        raise RuntimeError(f"docker down failed: {(proc.stderr or '')[-400:]}")
    registry.delete(conn, name)


def read_static_routes(data_dir: str, name: str) -> str:
    """The stack's OPENVPN_STATIC_ROUTES as the tenant .env has it RIGHT
    NOW — read live, not from the registry, so hand-edited envs (the
    documented manual change path) are reflected without fleet action.
    Empty string = no routes = full-tunnel mode."""
    env_path = os.path.join(stack_dir(data_dir, name), ".env")
    try:
        with open(env_path) as fh:
            for line in fh:
                if line.startswith("OPENVPN_STATIC_ROUTES="):
                    return line.split("=", 1)[1].strip().strip("'").strip('"')
    except OSError:
        pass
    return ""


def read_max_users(data_dir: str, name: str, fallback=None):
    """The stack's MAX_VPN_USERS as the tenant .env has it RIGHT NOW.

    Read live for the same reason as static routes: the documented
    manual env-change path must be reflected without a registry write.
    Returns the fallback (the registry value) when the key is absent
    or malformed.
    """
    env_path = os.path.join(stack_dir(data_dir, name), ".env")
    try:
        with open(env_path) as fh:
            for line in fh:
                if line.startswith("MAX_VPN_USERS="):
                    raw = (
                        line.split("=", 1)[1]
                        .strip()
                        .strip("'")
                        .strip('"')
                    )
                    return int(raw) if raw.isdigit() else fallback
    except OSError:
        pass
    return fallback


def write_max_users(data_dir: str, name: str, max_users: int) -> None:
    """Persist a new quota in the tenant .env without touching secrets.

    Values stay single-quoted like every fleet-written env line. The
    caller applies the change with ``compose up -d``.
    """
    env_path = os.path.join(stack_dir(data_dir, name), ".env")
    with open(env_path) as fh:
        lines = fh.read().splitlines()
    replacement = f"MAX_VPN_USERS='{max_users}'"
    for index, line in enumerate(lines):
        if line.startswith("MAX_VPN_USERS="):
            lines[index] = replacement
            break
    else:
        lines.append(replacement)
    tmp_path = env_path + ".tmp"
    with open(tmp_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, env_path)


def update(conn, runner, data_dir: str, name: str) -> None:
    """Pull fresh GHCR images and recreate — the fleet's update story."""
    proc = _compose_cmd(runner, name, data_dir, "pull")
    if proc.returncode != 0:
        raise RuntimeError(f"docker pull failed: {(proc.stderr or '')[-400:]}")
    proc = _compose_cmd(runner, name, data_dir, "up", "-d")
    if proc.returncode != 0:
        raise RuntimeError(f"docker up failed: {(proc.stderr or '')[-400:]}")
    return {"name": name, "status": "updated"}
