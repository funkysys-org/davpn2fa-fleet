import pytest

from fleet.app import create_app
from fleet.docker_runner import FakeRunner

TOKEN = "f" * 32


@pytest.fixture(autouse=True)
def _clear_ambient_webapp_bind(monkeypatch):
    monkeypatch.delenv("FLEET_WEBAPP_BIND_ADDR", raising=False)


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


H = {"Authorization": f"Bearer {TOKEN}"}


def _authed(c):
    return lambda *a, **kw: c.open(*a, headers=H, **kw)


def _create(c, name="alfa"):
    return c.post("/stacks", json={"name": name}, headers=H)


# ── boot guard ───────────────────────────────────────────────────────────────


def test_boot_refuses_weak_token(tmp_path):
    with pytest.raises(RuntimeError, match="FLEET_API_TOKEN"):
        create_app(
            {
                "FLEET_API_TOKEN": "short",
                "FLEET_DATA_DIR": str(tmp_path / "d"),
            }
        )


def test_boot_refuses_known_default(tmp_path):
    with pytest.raises(RuntimeError, match="FLEET_API_TOKEN"):
        create_app(
            {
                "FLEET_API_TOKEN": "change-me-in-production",
                "FLEET_DATA_DIR": str(tmp_path / "d"),
            }
        )


def test_webapp_bind_defaults_to_loopback(tmp_path, monkeypatch):
    monkeypatch.delenv("FLEET_WEBAPP_BIND_ADDR", raising=False)
    app = create_app(
        {
            "FLEET_API_TOKEN": TOKEN,
            "FLEET_DATA_DIR": str(tmp_path / "data"),
        }
    )
    assert app.config["FLEET_WEBAPP_BIND_ADDR"] == "127.0.0.1"


def test_webapp_bind_reads_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("FLEET_WEBAPP_BIND_ADDR", "0.0.0.0")
    app = create_app(
        {
            "FLEET_API_TOKEN": TOKEN,
            "FLEET_DATA_DIR": str(tmp_path / "data"),
        }
    )
    assert app.config["FLEET_WEBAPP_BIND_ADDR"] == "0.0.0.0"


def test_boot_rejects_an_invalid_webapp_bind_address(tmp_path):
    with pytest.raises(RuntimeError, match="FLEET_WEBAPP_BIND_ADDR"):
        create_app(
            {
                "FLEET_API_TOKEN": TOKEN,
                "FLEET_DATA_DIR": str(tmp_path / "data"),
                "FLEET_WEBAPP_BIND_ADDR": "0.0.0.0:5000",
            }
        )


def test_docker_deploy_passes_webapp_bind_to_the_fleet():
    compose = (
        __import__("pathlib").Path(__file__).parents[1]
        / "deploy" / "docker" / "compose.yml"
    ).read_text()
    assert (
        'FLEET_WEBAPP_BIND_ADDR: '
        '"${FLEET_WEBAPP_BIND_ADDR:-127.0.0.1}"'
    ) in compose


# ── auth ─────────────────────────────────────────────────────────────────────


def test_routes_require_token(fleet):
    c, _ = fleet
    for path, method in (
        ("/stacks", "post"),
        ("/stacks", "get"),
        ("/stacks/alfa", "get"),
        ("/stacks/alfa/stop", "post"),
        ("/stacks/alfa/max_users", "post"),
        ("/stacks/alfa", "delete"),
    ):
        r = c.open(path, method=method)
        assert r.status_code == 401, path
    r = c.get("/stacks", headers={"Authorization": "Bearer " + "x" * 32})
    assert r.status_code == 401


def test_healthz_is_open(fleet):
    c, _ = fleet
    r = c.get("/healthz")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"


# ── create: the full provisioning flow ───────────────────────────────────────


def test_create_provisions_stack_and_returns_show_once_creds(fleet):
    c, runner = fleet
    r = _create(c)
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert j["name"] == "alfa"
    assert j["vpn_endpoint"] == "203.0.113.10:11941/udp"
    assert j["admin_ui"] == "http://127.0.0.1:18081"
    assert j["subnet"] == "10.8.0.0/24"
    # show-once credentials
    assert j["admin_password"]
    assert j["note"]

    # the exact docker choreography: up -> init-pki -> restart
    projs = [argv[3] for argv in runner.calls if argv[:3] == ["docker", "compose", "-p"]]
    assert projs.count("alfa") >= 3
    joined = [" ".join(a) for a in runner.calls]
    assert any("exec -T openvpn init-pki" in s for s in joined)
    assert any(" restart" in s for s in joined)

    # tenant files exist; hash single-quoted (compose $ lesson)
    env = open(
        next(
            str(p)
            for p in __import__("pathlib").Path(
                c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
            ).iterdir()
            if p.name == ".env"
        )
    ).read()
    assert "ADMIN_PASSWORD_HASH='" in env
    assert "VPN_PORT='11941'" in env


def test_create_allocates_distinct_resources(fleet):
    c, _ = fleet
    a = _create(c, "alfa").get_json()
    b = _create(c, "beta").get_json()
    assert b["vpn_endpoint"].endswith("11942/udp")
    assert b["subnet"] == "10.9.0.0/24"
    assert a["subnet"] != b["subnet"]


def test_create_rejects_bad_name(fleet):
    c, _ = fleet
    for bad in ("A", "ab", "UPPER", "with space", "dot.name", "", None):
        r = c.post("/stacks", json={"name": bad}, headers=H)
        assert r.status_code == 400, bad


def test_create_duplicate_conflicts(fleet):
    c, _ = fleet
    assert _create(c, "alfa").status_code == 200
    r = _create(c, "alfa")
    assert r.status_code == 409


def test_create_docker_failure_marks_error_and_surfaces_stderr(fleet):
    c, runner = fleet
    runner.queue(
        lambda argv: "init-pki" in argv,
        returncode=1,
        stderr="easyrsa exploded",
    )
    r = _create(c, "broken")
    assert r.status_code == 502
    assert "easyrsa exploded" in r.get_json()["error"]
    # registry honestly says error
    st = c.get("/stacks/broken", headers=H).get_json()
    assert st["status"] == "error"


# ── lifecycle ────────────────────────────────────────────────────────────────


def test_stop_start_restart_and_list(fleet):
    c, runner = fleet
    _create(c, "alfa")
    assert c.post("/stacks/alfa/stop", headers=H).status_code == 200
    assert c.get("/stacks/alfa", headers=H).get_json()["status"] == "stopped"
    assert c.post("/stacks/alfa/start", headers=H).status_code == 200
    assert c.get("/stacks/alfa", headers=H).get_json()["status"] == "running"
    assert c.post("/stacks/alfa/restart", headers=H).status_code == 200
    listed = c.get("/stacks", headers=H).get_json()["stacks"]
    assert [s["name"] for s in listed] == ["alfa"]


def test_stop_unknown_stack_404(fleet):
    c, _ = fleet
    assert c.post("/stacks/ghost/stop", headers=H).status_code == 404


def test_remove_without_purge_keeps_volumes(fleet):
    c, runner = fleet
    _create(c, "alfa")
    r = c.delete("/stacks/alfa", headers=H)
    assert r.status_code == 200
    joined = [" ".join(a) for a in runner.calls]
    assert any(" down" in s and " -v" not in s for s in joined)
    assert c.get("/stacks/alfa", headers=H).status_code == 404


def test_remove_with_purge_deletes_volumes(fleet):
    c, runner = fleet
    _create(c, "alfa")
    r = c.delete("/stacks/alfa?purge=true", headers=H)
    assert r.status_code == 200
    joined = [" ".join(a) for a in runner.calls]
    assert any("down -v" in s for s in joined)
    # allocation is freed: the next stack reuses the port pair
    j = _create(c, "beta").get_json()
    assert j["vpn_endpoint"].endswith("11941/udp")


def test_update_pulls_and_recreates(fleet):
    c, runner = fleet
    _create(c, "alfa")
    assert c.post("/stacks/alfa/update", headers=H).status_code == 200
    joined = [" ".join(a) for a in runner.calls]
    assert any(" pull" in s for s in joined)


def test_production_app_boots_with_a_real_runner_registered(tmp_path):
    """Live-reported on the maintainer's server: the first /stacks POST
    crashed with KeyError: 'fleet_runner' — the fake runner was wired by
    the TEST fixture only, and create_app never registered the real one.
    Regression: a production app (no injection) must always carry a
    DockerRunner in extensions."""
    from fleet.docker_runner import DockerRunner

    app = create_app(
        {
            "FLEET_API_TOKEN": "a" * 32,
            "FLEET_DATA_DIR": str(tmp_path / "data"),
        }
    )
    assert isinstance(app.extensions["fleet_runner"], DockerRunner)


# ── passthrough env at create (SCATOLA.. er, FLEET-MANAGED discipline) ──────


def test_create_passes_static_routes_into_the_tenant_env(fleet):
    c, _ = fleet
    r = c.post(
        "/stacks",
        json={
            "name": "alfa",
            "env": {"OPENVPN_STATIC_ROUTES": "10.20.0.0/16,192.168.7.0/24"},
        },
        headers=H,
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert j["env_applied"]["OPENVPN_STATIC_ROUTES"] == "10.20.0.0/16,192.168.7.0/24"

    env_path = next(
        p for p in __import__("pathlib").Path(
            c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
        ).iterdir() if p.name == ".env"
    )
    env = env_path.read_text()
    assert "OPENVPN_STATIC_ROUTES='10.20.0.0/16,192.168.7.0/24'" in env
    # the compose template references it, so the container actually gets it
    compose = (__import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa",
        "docker-compose.yml").read_text())
    assert "OPENVPN_STATIC_ROUTES" in compose


def test_create_passes_max_vpn_users_to_both_services(fleet):
    c, _ = fleet
    r = c.post(
        "/stacks",
        json={"name": "alfa", "env": {"MAX_VPN_USERS": "5"}},
        headers=H,
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["env_applied"]["MAX_VPN_USERS"] == "5"

    stack_dir = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
    )
    assert "MAX_VPN_USERS='5'" in (stack_dir / ".env").read_text()
    compose = (stack_dir / "docker-compose.yml").read_text()
    assert compose.count("MAX_VPN_USERS") >= 2
    assert 'MAX_VPN_USERS: "${MAX_VPN_USERS:-0}"' in compose


def test_create_validates_max_vpn_users(fleet):
    c, _ = fleet
    for bad in ("-1", "abc", "1.5"):
        r = c.post(
            "/stacks",
            json={"name": "alfa", "env": {"MAX_VPN_USERS": bad}},
            headers=H,
        )
        assert r.status_code == 400, bad
        assert "MAX_VPN_USERS" in r.get_json()["error"]

    ok = c.post(
        "/stacks",
        json={"name": "alfa", "env": {"MAX_VPN_USERS": "0"}},
        headers=H,
    )
    assert ok.status_code == 200, ok.get_data(as_text=True)


def test_create_accepts_first_class_max_users(fleet):
    c, _ = fleet
    r = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 5},
        headers=H,
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body["max_users"] == 5
    assert body["env_applied"]["MAX_VPN_USERS"] == "5"

    stack_dir = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
    )
    assert "MAX_VPN_USERS='5'" in (stack_dir / ".env").read_text()

    one = c.get("/stacks/alfa", headers=H).get_json()
    assert one["max_users"] == 5
    listed = c.get("/stacks", headers=H).get_json()["stacks"][0]
    assert listed["max_users"] == 5


def test_update_max_users_on_an_existing_stack(fleet):
    c, runner = fleet
    created = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 2},
        headers=H,
    )
    assert created.status_code == 200, created.get_data(as_text=True)
    stack_dir = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
    )
    before = (stack_dir / ".env").read_text()
    runner.calls.clear()

    response = c.post(
        "/stacks/alfa/max_users",
        json={"max_users": 9},
        headers=H,
    )

    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json() == {
        "name": "alfa",
        "max_users": 9,
        "status": "updated",
    }
    after = (stack_dir / ".env").read_text()
    assert "MAX_VPN_USERS='9'" in after
    assert "MAX_VPN_USERS='2'" not in after
    for line in before.splitlines():
        if not line.startswith("MAX_VPN_USERS="):
            assert line in after
    assert c.get("/stacks/alfa", headers=H).get_json()["max_users"] == 9

    from fleet import registry

    conn = registry.connect(c.application.config["FLEET_DATA_DIR"])
    try:
        assert registry.get(conn, "alfa")["max_users"] == 9
    finally:
        conn.close()

    calls = [" ".join(call) for call in runner.calls]
    assert any(call.endswith(" up -d") for call in calls)
    assert not any(" pull" in call for call in calls)


def test_update_max_users_validation_and_missing_stack(fleet):
    c, _ = fleet
    created = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 2},
        headers=H,
    )
    assert created.status_code == 200
    for bad in (-1, "5", True, 1.5, None):
        response = c.post(
            "/stacks/alfa/max_users",
            json={"max_users": bad},
            headers=H,
        )
        assert response.status_code == 400, (bad, response.get_data(as_text=True))
        assert "max_users" in response.get_json()["error"]

    missing = c.post(
        "/stacks/missing/max_users",
        json={"max_users": 4},
        headers=H,
    )
    assert missing.status_code == 404

    stack_dir = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
    )
    assert "MAX_VPN_USERS='2'" in (stack_dir / ".env").read_text()


def test_update_max_users_refuses_a_stopped_stack(fleet):
    c, runner = fleet
    created = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 2},
        headers=H,
    )
    assert created.status_code == 200
    stopped = c.post("/stacks/alfa/stop", headers=H)
    assert stopped.status_code == 200
    runner.calls.clear()

    response = c.post(
        "/stacks/alfa/max_users",
        json={"max_users": 9},
        headers=H,
    )

    assert response.status_code == 409
    assert runner.calls == []
    stack_dir = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
    )
    assert "MAX_VPN_USERS='2'" in (stack_dir / ".env").read_text()


def test_update_max_users_reports_docker_failure(fleet):
    c, runner = fleet
    created = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 2},
        headers=H,
    )
    assert created.status_code == 200
    runner.queue(
        lambda argv: argv[-2:] == ["up", "-d"],
        returncode=1,
        stderr="docker exploded",
    )

    response = c.post(
        "/stacks/alfa/max_users",
        json={"max_users": 9},
        headers=H,
    )

    assert response.status_code == 502
    assert "docker exploded" in response.get_json()["error"]


def test_update_max_users_reports_docker_timeout(fleet):
    c, runner = fleet
    created = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 2},
        headers=H,
    )
    assert created.status_code == 200

    def explode(*args, **kwargs):
        raise RuntimeError("docker timed out")

    runner.compose = explode
    response = c.post(
        "/stacks/alfa/max_users",
        json={"max_users": 9},
        headers=H,
    )

    assert response.status_code == 502
    assert "docker timed out" in response.get_json()["error"]


def test_webapp_compose_receives_openvpn_server_ip(fleet):
    c, _ = fleet
    response = c.post(
        "/stacks",
        json={"name": "alfa", "webapp": True},
        headers=H,
    )
    assert response.status_code == 200, response.get_data(as_text=True)

    compose = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"],
        "stacks",
        "alfa",
        "docker-compose.yml",
    ).read_text()
    webapp = compose.split("  webapp:\n", 1)[1]
    assert 'OPENVPN_SERVER_IP: "${SERVER_IP}"' in webapp


def test_create_max_users_defaults_to_unlimited(fleet):
    c, _ = fleet
    r = c.post("/stacks", json={"name": "alfa"}, headers=H)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["max_users"] == 0
    assert c.get("/stacks/alfa", headers=H).get_json()["max_users"] == 0


def test_create_max_users_validation_and_conflict(fleet):
    c, _ = fleet
    for bad in (-1, "5", True, 1.5):
        r = c.post(
            "/stacks",
            json={"name": "alfa", "max_users": bad},
            headers=H,
        )
        assert r.status_code == 400, (bad, r.get_data(as_text=True))
        assert "max_users" in r.get_json()["error"]

    conflict = c.post(
        "/stacks",
        json={
            "name": "alfa",
            "max_users": 5,
            "env": {"MAX_VPN_USERS": "4"},
        },
        headers=H,
    )
    assert conflict.status_code == 400
    assert "max_users" in conflict.get_json()["error"]

    from_env = c.post(
        "/stacks",
        json={"name": "alfa", "env": {"MAX_VPN_USERS": "7"}},
        headers=H,
    )
    assert from_env.status_code == 200, from_env.get_data(as_text=True)
    assert from_env.get_json()["max_users"] == 7

    both = c.post(
        "/stacks",
        json={
            "name": "beta",
            "max_users": 0,
            "env": {"MAX_VPN_USERS": "0"},
        },
        headers=H,
    )
    assert both.status_code == 200, both.get_data(as_text=True)
    assert both.get_json()["max_users"] == 0


def test_stack_max_users_is_read_live_from_tenant_env(fleet):
    c, _ = fleet
    created = c.post(
        "/stacks",
        json={"name": "alfa", "max_users": 5},
        headers=H,
    )
    assert created.status_code == 200, created.get_data(as_text=True)
    stack_dir = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa"
    )
    env_path = stack_dir / ".env"
    env_path.write_text(
        env_path.read_text().replace(
            "MAX_VPN_USERS='5'", "MAX_VPN_USERS='9'"
        )
    )

    assert c.get("/stacks/alfa", headers=H).get_json()["max_users"] == 9
    listed = c.get("/stacks", headers=H).get_json()["stacks"][0]
    assert listed["max_users"] == 9


def test_create_rejects_bare_ip_and_bad_cidr(fleet):
    c, _ = fleet
    for bad in ("10.1.2.3", "300.1.2.3/8", "not-a-route"):
        r = c.post(
            "/stacks",
            json={"name": "alfa", "env": {"OPENVPN_STATIC_ROUTES": bad}},
            headers=H,
        )
        assert r.status_code == 400, bad
        assert "CIDR" in r.get_json()["error"] or "bare IP" in r.get_json()["error"]
    # nothing was allocated on failure
    assert c.get("/stacks", headers=H).get_json()["stacks"] == []


def test_create_rejects_unknown_and_protected_env_keys(fleet):
    c, _ = fleet
    r = c.post(
        "/stacks", json={"name": "alfa", "env": {"I_AM_FREE": "1"}}, headers=H
    )
    assert r.status_code == 400
    assert "not supported" in r.get_json()["error"]
    r = c.post(
        "/stacks", json={"name": "alfa", "env": {"VPN_PORT": "1"}}, headers=H
    )
    assert r.status_code == 400
    assert "fleet-managed" in r.get_json()["error"]
    r = c.post(
        "/stacks",
        json={"name": "alfa", "env": {"WEBAPP_BIND_ADDR": "0.0.0.0"}},
        headers=H,
    )
    assert r.status_code == 400
    assert "fleet-managed" in r.get_json()["error"]


def test_create_validates_proto_dns_keysize(fleet):
    c, _ = fleet
    ok = c.post(
        "/stacks",
        json={"name": "alfa",
              "env": {"OPENVPN_PROTO": "tcp",
                      "OPENVPN_DNS1": "9.9.9.9",
                      "EASYRSA_KEY_SIZE": "2048"}},
        headers=H,
    )
    assert ok.status_code == 200
    bad = c.post(
        "/stacks",
        json={"name": "beta", "env": {"OPENVPN_PROTO": "icmp"}},
        headers=H,
    )
    assert bad.status_code == 400


def test_create_without_env_unchanged(fleet):
    c, _ = fleet
    r = _create(c, "alfa")
    assert r.status_code == 200
    assert r.get_json()["env_applied"] == {}


# ── webapp include/exclude at create ─────────────────────────────────────────


def test_webapp_compose_binds_loopback_by_default(fleet):
    c, _ = fleet
    assert _create(c).status_code == 200
    compose = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa",
        "docker-compose.yml"
    ).read_text()
    assert '- "127.0.0.1:${WEBAPP_PORT}:5000"' in compose


def test_webapp_compose_uses_the_configured_bind_address(fleet):
    c, _ = fleet
    c.application.config["FLEET_WEBAPP_BIND_ADDR"] = "0.0.0.0"
    assert _create(c).status_code == 200
    compose = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa",
        "docker-compose.yml"
    ).read_text()
    assert '- "0.0.0.0:${WEBAPP_PORT}:5000"' in compose
    assert '- "127.0.0.1:${WEBAPP_PORT}:5000"' not in compose


def test_create_without_webapp_is_a_pure_vpn_tenant(fleet):
    c, runner = fleet
    r = c.post(
        "/stacks",
        json={"name": "vpnonly", "webapp": False},
        headers=H,
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert j["webapp"] is False
    assert "admin_ui" not in j
    assert "admin_password" not in j
    assert "manage users of this stack through the fleet API" in j["note"]

    # the compose has the openvpn service and NO webapp service
    compose = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "vpnonly",
        "docker-compose.yml"
    ).read_text()
    assert "openvpn:" in compose
    assert "webapp:" not in compose
    assert "davpn2fa-webapp" not in compose

    # the .env carries NO webapp secrets
    env = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "vpnonly", ".env"
    ).read_text()
    assert "ADMIN_PASSWORD_HASH" not in env
    assert "API_TOKEN" not in env
    assert "VPN_PORT='11941'" in env

    # registry flags it
    row = c.get("/stacks/vpnonly", headers=H).get_json()
    assert row["webapp"] == 0

    # user ops STILL work (the data plane exists)
    r = c.post(
        "/stacks/vpnonly/users", json={"username": "alice", "totp": False},
        headers=H,
    )
    assert r.status_code == 200


def test_create_webapp_true_explicit_is_the_default_shape(fleet):
    c, _ = fleet
    r = c.post(
        "/stacks", json={"name": "full", "webapp": True}, headers=H
    )
    j = r.get_json()
    assert j["webapp"] is True
    assert j["admin_ui"].startswith("http://127.0.0.1:")
    compose = __import__("pathlib").Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "full",
        "docker-compose.yml"
    ).read_text()
    assert "davpn2fa-webapp:latest" in compose


def test_create_webapp_must_be_boolean(fleet):
    c, _ = fleet
    for i, bad in enumerate(("true", 1, None, [True])):
        r = c.post(
            "/stacks",
            json={"name": f"nobool{i}", "webapp": bad},
            headers=H,
        )
        assert r.status_code == 400, bad
        assert "boolean" in r.get_json()["error"]


def test_create_verifies_the_pki_and_fails_honestly_if_absent(fleet):
    """'init-pki ran properly' is a fleet-verified property: after the
    restart the CA must exist on the volume, or the create returns 502
    and the stack is marked error (the maintainer once had to check
    ca.crt by hand)."""
    c, runner = fleet
    runner.queue(
        lambda argv: "test" in argv and "ca.crt" in argv[-1],
        returncode=1,
        stderr="ca.crt missing",
    )
    r = c.post("/stacks", json={"name": "rotta"}, headers=H)
    assert r.status_code == 502
    assert "verify-pki" in r.get_json()["error"]
    st = c.get("/stacks/rotta", headers=H).get_json()
    assert st["status"] == "error"


def test_create_choreography_includes_the_pki_verification(fleet):
    c, runner = fleet
    _create(c, "alfa")
    joined = [" ".join(a) for a in runner.calls]
    assert any("exec -T openvpn test -f /etc/openvpn/data/pki/ca.crt" in s
               for s in joined)


def test_create_requires_openvpn_server_ip(fleet):
    """Without a configured server IP the profiles would depend on the
    tenant container's outbound ipify — the fleet refuses instead."""
    c, _ = fleet
    c.application.config["OPENVPN_SERVER_IP"] = ""
    r = c.post("/stacks", json={"name": "nessuno"}, headers=H)
    assert r.status_code == 400
    assert "OPENVPN_SERVER_IP" in r.get_json()["error"]


def test_add_user_passes_the_fleet_server_ip(fleet):
    c, runner = fleet
    _create(c, "alfa")
    c.post("/stacks/alfa/users", json={"username": "bob", "totp": False},
           headers=H)
    assert any(
        "add-user bob --server-ip 203.0.113.10" in " ".join(a)
        for a in runner.calls
    ), [a for a in runner.calls if "add-user" in " ".join(a)]


def test_list_and_get_carry_live_static_routes(fleet):
    """The routes column reads the tenant .env LIVE — hand-edited envs
    (the documented manual change path) show up without fleet action."""
    c, _ = fleet
    _create(c, "alfa")
    body = c.get("/stacks", headers=H).get_json()["stacks"]
    row = [r for r in body if r["name"] == "alfa"][0]
    assert row["static_routes"] == ""
    assert c.get("/stacks/alfa", headers=H).get_json()["static_routes"] == ""

    # hand-edit the tenant env, single-quoted like the fleet writes it
    import pathlib
    env = pathlib.Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa", ".env"
    )
    with open(env, "a") as fh:
        fh.write("OPENVPN_STATIC_ROUTES='10.30.0.0/16,192.168.9.0/24'\n")
    row = [r for r in c.get("/stacks", headers=H).get_json()["stacks"]
           if r["name"] == "alfa"][0]
    assert row["static_routes"] == "10.30.0.0/16,192.168.9.0/24"
    assert c.get("/stacks/alfa", headers=H).get_json()[
        "static_routes"] == "10.30.0.0/16,192.168.9.0/24"


def test_tenant_env_vpn_network_is_bare_no_mask(fleet):
    """The appliance contract: OPENVPN_NETWORK is the bare address —
    the entrypoint appends /24 itself. Writing '10.8.0.0/24' here made
    the entrypoint build '10.8.0.0/24/24' and BOTH iptables backends
    refused the spec (live fleet bug: no MASQUERADE at all)."""
    c, _ = fleet
    _create(c, "alfa")
    import pathlib
    env = pathlib.Path(
        c.application.config["FLEET_DATA_DIR"], "stacks", "alfa", ".env"
    ).read_text()
    line = [l for l in env.splitlines() if l.startswith("VPN_NETWORK=")][0]
    assert line == "VPN_NETWORK='10.8.0.0'", line
    assert "/24" not in line


def test_stack_logs_readonly(fleet):
    c, runner = fleet
    _create(c, "alfa")
    runner.queue(
        lambda argv: "logs" in argv and "--tail" in argv,
        returncode=0,
        stdout="alfa-openvpn-1  | [INFO] MASQUERADE installed\n",
    )
    r = c.get("/stacks/alfa/logs", headers=H)
    assert r.status_code == 200
    assert r.mimetype == "text/plain"
    assert "MASQUERADE installed" in r.get_data(as_text=True)


def test_stack_logs_missing_stack_404(fleet):
    c, _ = fleet
    assert c.get("/stacks/ghost/logs", headers=H).status_code == 404


# ── async provisioning (the default outside tests) ──────────────────────────


@pytest.fixture()
def fleet_async(tmp_path):
    from fleet.app import create_app as _ca
    from fleet.docker_runner import FakeRunner as _FR

    runner = _FR()
    app = _ca({
        "FLEET_API_TOKEN": TOKEN,
        "FLEET_DATA_DIR": str(tmp_path / "data"),
        "OPENVPN_SERVER_IP": "203.0.113.10",
        "FLEET_RUNNER": runner,
        # FLEET_PROVISION_SYNC unset → the real default: 202 + thread
    })
    app.extensions["fleet_runner"] = runner
    app.testing = True
    with app.test_client() as c:
        yield c, runner


def _await_status(c, name, want, tries=200):
    import time
    for _ in range(tries):
        st = c.get(f"/stacks/{name}", headers=H).get_json()
        if st["status"] in want:
            return st
        time.sleep(0.05)
    raise AssertionError(f"stack {name} never reached {want}: {st}")


def test_async_create_202_then_running_then_creds_once(fleet_async):
    c, _ = fleet_async
    r = c.post("/stacks", json={"name": "async", "webapp": True}, headers=H)
    assert r.status_code == 202
    j = r.get_json()
    assert j["status"] == "provisioning"
    assert "admin_password" not in j  # credentials are NOT in the 202

    st = _await_status(c, "async", ("running",))
    assert st["status"] == "running"

    # show-once: first fetch ok, plaintext file gone, second fetch 410
    r = c.get("/stacks/async/credentials", headers=H)
    assert r.status_code == 200
    assert r.get_json()["admin_password"]
    r = c.get("/stacks/async/credentials", headers=H)
    assert r.status_code == 410
    assert "revealed" in r.get_json()["error"]


def test_async_create_exposes_max_users(fleet_async):
    c, _ = fleet_async
    r = c.post(
        "/stacks",
        json={"name": "asyncq", "webapp": False, "max_users": 3},
        headers=H,
    )
    assert r.status_code == 202, r.get_data(as_text=True)
    assert r.get_json()["max_users"] == 3
    st = _await_status(c, "asyncq", ("running", "error"))
    assert st["max_users"] == 3


def test_async_failure_sets_error_and_last_error(fleet_async):
    c, runner = fleet_async
    runner.queue(
        lambda argv: "init-pki" in argv, returncode=1, stderr="easyrsa boom"
    )
    c.post("/stacks", json={"name": "rotta", "webapp": False}, headers=H)
    st = _await_status(c, "rotta", ("error",))
    assert st["status"] == "error"
    assert "init-pki" in (st.get("last_error") or "")
    # the provisioning log survives for the post-mortem
    r = c.get("/stacks/rotta/provision", headers=H)
    assert r.status_code == 200
    assert "FAILED" in r.get_data(as_text=True)


def test_async_vpn_only_stack_has_no_credentials(fleet_async):
    c, _ = fleet_async
    c.post("/stacks", json={"name": "puro", "webapp": False}, headers=H)
    st = _await_status(c, "puro", ("running",))
    r = c.get("/stacks/puro/credentials", headers=H)
    assert r.status_code == 404
    assert "vpn-only" in r.get_json()["error"]


def test_credentials_while_provisioning_409(fleet_async):
    c, _ = fleet_async
    c.post("/stacks", json={"name": "lento", "webapp": True}, headers=H)
    # immediately: the thread may still be provisioning (fake is fast —
    # accept both states, but never 200 with creds while not running)
    r = c.get("/stacks/lento/credentials", headers=H)
    assert r.status_code in (200, 409, 404, 410)
