"""Per-stack user operations — docker exec into the tenant's openvpn
container, exactly the CLI verbs the maintainer runs by hand, minus
the terminal:

  add-user <username> [--no-totp]   list-users [--json]
  revoke-user <username>            cat the TOTP seed -> PNG QR

Username rules are enforced HERE (the API edge) and inside add-user.sh:
[a-zA-Z0-9_-] only — the value is passed as a single exec argv element,
never through a shell, so there is no injection surface by construction.
"""

import re
import secrets

USERNAME_RE = r"^[a-zA-Z0-9_-]{1,32}$"
GA_PATH_FMT = "/etc/openvpn/data/users/{u}/.google_authenticator"
# same URI shape show-qr.sh emits
OTPURI_FMT = ("otpauth://totp/OpenVPN:{u}?secret={s}&issuer=OpenVPN"
              "&algorithm=SHA1&digits=6&period=30")


def validate_username(username: str) -> str:
    if not isinstance(username, str) or not re.fullmatch(
        USERNAME_RE, username or ""
    ):
        raise ValueError("username must match [a-zA-Z0-9_-]{1,32}")
    return username


def add_user(conn, runner, name: str, username: str, totp: bool = True):
    validate_username(username)
    argv = ["add-user", username]
    if not totp:
        argv.append("--no-totp")
    proc = runner.exec(name, "openvpn", *argv)
    if proc.returncode != 0:
        raise RuntimeError(
            f"add-user failed: {(proc.stderr or proc.stdout)[-400:]}"
        )
    return {"username": username, "totp": totp}


def list_users(conn, runner, name: str):
    proc = runner.exec(name, "openvpn", "list-users", "--json")
    if proc.returncode != 0:
        raise RuntimeError(
            f"list-users failed: {(proc.stderr or proc.stdout)[-400:]}"
        )
    import json

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"list-users returned malformed JSON: {exc} — "
            "check that the davpn2fa image carries the --json flag"
        ) from exc


def revoke_user(conn, runner, name: str, username: str):
    validate_username(username)
    proc = runner.exec(name, "openvpn", "revoke-user", username)
    if proc.returncode != 0:
        raise RuntimeError(
            f"revoke-user failed: {(proc.stderr or proc.stdout)[-400:]}"
        )
    return {"username": username, "revoked": True}


def user_qr(conn, runner, name: str, username: str):
    """Read the TOTP seed inside the container and render the QR as PNG.

    Same data show-qr.sh displays — but as an image an API can hand to
    a phone, not ANSI art for a terminal. The seed travels only between
    the container, the fleet process and the caller over TLS.
    """
    validate_username(username)
    proc = runner.exec(
        name, "openvpn", "cat", GA_PATH_FMT.format(u=username)
    )
    if proc.returncode != 0:
        raise FileNotFoundError(
            f"no TOTP secret for '{username}' — was it created with TOTP?"
        )
    secret = proc.stdout.strip().splitlines()[0].strip()
    uri = OTPURI_FMT.format(u=username, s=secret)
    import io

    import qrcode

    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue(), uri
