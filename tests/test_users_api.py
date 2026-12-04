import json

import pytest

from fleet.app import create_app
from fleet.docker_runner import FakeRunner

TOKEN = "f" * 32
H = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture()
def fleet(tmp_path):
    runner = FakeRunner()
    app = create_app(
        {
            "FLEET_API_TOKEN": TOKEN,
            "FLEET_DATA_DIR": str(tmp_path / "data"),
            "OPENVPN_SERVER_IP": "203.0.113.10",
            "FLEET_PROVISION_SYNC": True,
            "FLEET_RUNNER": runner,
        }
    )
    app.extensions["fleet_runner"] = runner
    app.testing = True
    with app.test_client() as c:
        yield c, runner


def _mkstack(c, name="alfa"):
    r = c.post("/stacks", json={"name": name}, headers=H)
    assert r.status_code == 200
    return r.get_json()


# ── add ──────────────────────────────────────────────────────────────────────


def test_add_user_execs_in_the_right_container(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    r = c.post(
        "/stacks/alfa/users", json={"username": "alice"}, headers=H
    )
    assert r.status_code == 200
    assert r.get_json() == {"username": "alice", "totp": True}
    assert [
        "docker", "compose", "-p", "alfa", "exec", "-T", "openvpn",
        "add-user", "alice", "--server-ip", "203.0.113.10",
    ] in runner.calls


def test_add_user_no_totp_flag(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    r = c.post(
        "/stacks/alfa/users",
        json={"username": "svc", "totp": False},
        headers=H,
    )
    assert r.status_code == 200
    assert [
        "docker", "compose", "-p", "alfa", "exec", "-T", "openvpn",
        "add-user", "svc", "--server-ip", "203.0.113.10", "--no-totp",
    ] in runner.calls


@pytest.mark.parametrize(
    "bad", ["", "sp ace", "dot.name", "àccento", "x" * 33, "sp?cial", None]
)
def test_add_user_rejects_bad_usernames(fleet, bad):
    c, _ = fleet
    _mkstack(c, "alfa")
    r = c.post("/stacks/alfa/users", json={"username": bad}, headers=H)
    assert r.status_code == 400
    assert "username must match" in r.get_json()["error"]


def test_add_user_docker_failure_surfaces(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    runner.queue(
        lambda argv: "add-user" in argv and "alice" in argv,
        returncode=1,
        stderr="[ERROR] user exists",
    )
    r = c.post("/stacks/alfa/users", json={"username": "alice"}, headers=H)
    assert r.status_code == 502
    assert "user exists" in r.get_json()["error"]


# ── list ─────────────────────────────────────────────────────────────────────


def test_list_users_parses_json_flag_output(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    canned = json.dumps(
        [
            {"username": "alice", "cert": "valid", "totp": "configured",
             "expires": "2027-02-01"},
            {"username": "bob", "cert": "valid", "totp": "missing",
             "expires": "2027-03-01"},
        ]
    )
    runner.queue(
        lambda argv: "list-users" in argv and "--json" in argv,
        returncode=0,
        stdout=canned,
    )
    r = c.get("/stacks/alfa/users", headers=H)
    assert r.status_code == 200
    users = r.get_json()
    assert [u["username"] for u in users] == ["alice", "bob"]


def test_list_users_without_json_flag_is_an_honest_502(fleet):
    """If the deployed davpn2fa image predates --json, the fleet says so
    instead of parsing human tables with regexes."""
    c, runner = fleet
    _mkstack(c, "alfa")
    runner.queue(
        lambda argv: "list-users" in argv,
        returncode=0,
        stdout="  USERNAME  CERT  TOTP  EXPIRES\n  alice     valid ...",
    )
    r = c.get("/stacks/alfa/users", headers=H)
    assert r.status_code == 502
    assert "--json" in r.get_json()["error"]


# ── revoke ───────────────────────────────────────────────────────────────────


def test_revoke_user(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    r = c.delete("/stacks/alfa/users/bob", headers=H)
    assert r.status_code == 200
    assert r.get_json() == {"username": "bob", "revoked": True}
    assert [
        "docker", "compose", "-p", "alfa", "exec", "-T", "openvpn",
        "revoke-user", "--yes", "bob",
    ] in runner.calls


def test_revoke_bad_username_400(fleet):
    c, _ = fleet
    _mkstack(c, "alfa")
    assert c.delete("/stacks/alfa/users/bad name", headers=H).status_code == 400


# ── QR ───────────────────────────────────────────────────────────────────────


def test_user_qr_png_and_otpauth_uri(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    secret = "JBSWY3DPEHPK3PXP"
    runner.queue(
        lambda argv: "cat" in argv and any("alice" in str(a) for a in argv),
        returncode=0,
        stdout=f"{secret}\n\" RATE_LIMIT 3 30\n",
    )
    r = c.get("/stacks/alfa/users/alice/qr.png", headers=H)
    assert r.status_code == 200
    assert r.mimetype == "image/png"
    assert r.data[:8] == b"\x89PNG\r\n\x1a\n"
    uri = r.headers["X-Otpauth-URI"]
    assert uri == (
        f"otpauth://totp/OpenVPN:alice?secret={secret}&issuer=OpenVPN"
        "&algorithm=SHA1&digits=6&period=30"
    )


def test_user_qr_without_totp_404(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    runner.queue(
        lambda argv: "cat" in argv,
        returncode=1,
        stderr="No such file",
    )
    r = c.get("/stacks/alfa/users/svc/qr.png", headers=H)
    assert r.status_code == 404
    assert "no TOTP secret" in r.get_json()["error"]


def test_user_routes_on_unknown_stack_404(fleet):
    c, _ = fleet
    assert c.get("/stacks/ghost/users", headers=H).status_code == 404
    assert c.post(
        "/stacks/ghost/users", json={"username": "x"}, headers=H
    ).status_code == 404


def test_user_ovpn_download(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    profile = "client\ndev tun\nremote 203.0.113.10 11941\n<ca>…</ca>\n"
    runner.queue(
        lambda argv: "cat" in argv and any("clients/alice.ovpn" in str(a) for a in argv),
        returncode=0,
        stdout=profile,
    )
    r = c.get("/stacks/alfa/users/alice/ovpn", headers=H)
    assert r.status_code == 200
    assert r.mimetype == "application/x-openvpn-profile"
    assert "attachment" in r.headers["Content-Disposition"]
    assert "alice.ovpn" in r.headers["Content-Disposition"]
    assert r.data == profile.encode()


def test_user_ovpn_missing_404(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    runner.queue(
        lambda argv: "cat" in argv,
        returncode=1,
        stderr="No such file",
    )
    r = c.get("/stacks/alfa/users/bob/ovpn", headers=H)
    assert r.status_code == 404
    assert "profile" in r.get_json()["error"]


def test_revoke_passes_yes_flag(fleet):
    """The appliance's revoke-user prompts interactively; read -rp
    prints nothing on a non-tty and dies on EOF (rc=1, no output).
    The fleet always passes --yes — its own UI already confirmed."""
    c, runner = fleet
    _mkstack(c, "alfa")
    r = c.delete("/stacks/alfa/users/bob", headers=H)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert any(
        "revoke-user --yes bob" in " ".join(a) for a in runner.calls
    ), [a for a in runner.calls if "revoke-user" in " ".join(a)]


def test_revoke_failure_reports_rc_even_without_output(fleet):
    c, runner = fleet
    _mkstack(c, "alfa")
    runner.queue(
        lambda argv: "revoke-user" in argv,
        returncode=1,
        stderr="",
    )
    r = c.delete("/stacks/alfa/users/bob", headers=H)
    assert r.status_code == 502
    assert "rc=1" in r.get_json()["error"]
    assert "no output" in r.get_json()["error"]
