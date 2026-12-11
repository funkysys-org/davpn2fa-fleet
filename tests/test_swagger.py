"""Swagger surface: the OpenAPI spec must exist, be valid, and cover
every fleet route group — the docs are the API's manual."""

import json

import pytest

from fleet.app import create_app

TOKEN = "f" * 32


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        {
            "FLEET_API_TOKEN": TOKEN,
            "FLEET_DATA_DIR": str(tmp_path / "data"),
        }
    )
    app.testing = True
    with app.test_client() as c:
        yield c


def test_apidocs_json_served_open(client):
    r = client.get("/apispec_1.json")
    assert r.status_code == 200
    spec = r.get_json()
    assert spec["info"]["title"] == "davpn2fa-fleet"
    assert "bearerAuth" in spec["securityDefinitions"]


def test_spec_covers_every_route_group(client):
    spec = client.get("/apispec_1.json").get_json()
    paths = spec["paths"]
    for expected in (
        "/stacks",
        "/stacks/{name}",
        "/stacks/{name}/start",
        "/stacks/{name}/stop",
        "/stacks/{name}/restart",
        "/stacks/{name}/update",
        "/stacks/{name}/users",
        "/stacks/{name}/users/{username}",
        "/stacks/{name}/users/{username}/qr.png",
        "/healthz",
    ):
        assert expected in paths, f"route missing from the spec: {expected}"


def test_create_schema_exposes_max_users(client):
    spec = client.get("/apispec_1.json").get_json()
    post = spec["paths"]["/stacks"]["post"]
    body = next(p for p in post["parameters"] if p["in"] == "body")
    props = body["schema"]["properties"]
    assert props["max_users"]["type"] == "integer"
    assert props["max_users"]["minimum"] == 0


def test_spec_routes_declare_bearer_security(client):
    spec = client.get("/apispec_1.json").get_json()
    for path, methods in spec["paths"].items():
        if path == "/healthz":
            continue
        for method, op in methods.items():
            if method not in ("get", "post", "delete"):
                continue
            sec = op.get("security") or spec.get("security")
            assert sec, f"{method.upper()} {path} declares no security"
