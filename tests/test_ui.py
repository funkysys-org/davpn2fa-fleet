"""The console route: a single HTML page, open (like /apidocs) — all
data stays behind the token-gated API it calls."""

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


def test_ui_served_open_as_html(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.mimetype == "text/html"
    assert "davpn2fa-fleet" in r.get_data(as_text=True)


def test_ui_does_not_leak_stack_data(client):
    """The page is a static shell: no stack names, no ports — the
    data lives behind the token-gated API the page calls."""
    body = client.get("/").get_data(as_text=True)
    assert "10.8.0.0/24" not in body
    assert "11941" not in body


def test_favicon_served_open(client):
    """No more favicon 404 noise: both the modern (svg) and the legacy
    (ico probe) paths answer with the logo — no token needed."""
    c = client
    for path in ("/favicon.svg", "/favicon.ico"):
        r = c.get(path)
        assert r.status_code == 200, path
        assert r.mimetype == "image/svg+xml", path
        assert b"interlocked" not in r.data  # sanity: it is an svg file
        assert b"<svg" in r.data


def test_ui_validates_routes_before_sending(client):
    """The console mirrors the fleet's edge validation client-side:
    checkRoutes() must exist, run BEFORE the fetch in create(), and
    cover the server's exact rules (CIDR, /8../32, host bits, bare IPs)."""
    body = client.get("/").get_data(as_text=True)
    assert "function checkRoutes(" in body
    create_block = body.split("async function create()", 1)[1].split("const env", 1)[0]
    assert "checkRoutes(" in create_block
    assert "return;" in create_block  # it blocks, not warns
    # the rules mirrored
    for rule in ("prefix must be /8../32", "has host bits set",
                 "bare IPs cannot be static routes"):
        assert rule in body, rule
