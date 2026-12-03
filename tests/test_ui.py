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
