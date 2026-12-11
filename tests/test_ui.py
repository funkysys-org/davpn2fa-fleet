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
            "FLEET_WEBAPP_BIND_ADDR": "127.0.0.1",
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


def test_console_script_has_no_bare_html_lines(client):
    """String surgery on the console JS once emitted a bare `<td></td>`
    line — a SyntaxError that killed the WHOLE script ('saveToken is
    not defined' on every click). Regression: backtick-parity scan —
    any line of the script block starting with an HTML tag outside a
    template literal is that bug again."""
    import re

    body = client.get("/").get_data(as_text=True)
    script = body.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    depth = 0
    for i, line in enumerate(script.splitlines(), 1):
        if depth % 2 == 0:  # outside a template literal
            bad = re.match(r"\s*<[a-zA-Z!/]", line)
            assert not bad, f"line {i} is bare HTML in JS: {line.strip()[:60]!r}"
        depth += line.count("`")


import re


def test_console_wired_ids_exist_in_the_document(client):
    """Live bug: the log-view wiring ran at parse time against markup
    BELOW the script — null elements, dead buttons. Gate 1 (this):
    every id referenced via $("...") in the script must exist in the
    served HTML — typos and phantom ids die here."""
    import re

    body = client.get("/").get_data(as_text=True)
    script = body.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ids = set(re.findall(r'\$\("([\w-]+)"\)', script))
    missing = [i for i in ids if f'id="{i}"' not in body]
    assert not missing, f"script references missing ids: {missing}"


def test_console_dom_wiring_is_deferred(client):
    """Gate 2: top-level statements assigning .onclick to $("...") run
    at parse time — markup below the script is not there yet. The
    wiring must live inside a DOMContentLoaded callback."""
    body = client.get("/").get_data(as_text=True)
    script = body.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    for i, line in enumerate(script.splitlines(), 1):
        assert not re.match(r'^\$\("[\w-]+"\)\.\w+ =', line), \
            f"line {i} wires DOM at parse time: {line.strip()[:60]!r}"


def test_webapp_checkbox_unchecked_by_default(client):
    """The safe default is a pure-VPN tenant: the admin webapp is an
    explicit opt-in, not a pre-checked box."""
    body = client.get("/").get_data(as_text=True)
    assert 'id="c-webapp"' in body
    box_line = [l for l in body.splitlines() if 'id="c-webapp"' in l][0]
    assert "checked" not in box_line, box_line.strip()


def test_ui_exposes_max_users(client):
    body = client.get("/").get_data(as_text=True)
    assert 'id="c-max-users"' in body
    assert "<th>MAX USERS</th>" in body
    assert "max_users" in body


def test_stacks_table_layout(client):
    """The agreed layout: NAME STATUS VPN ADMIN-UI STATIC-ROUTES ACTIONS
    — no webapp column, the routes column is back (the API always
    carried static_routes; a misread once removed the column instead
    of the subnet one)."""
    body = client.get("/").get_data(as_text=True)
    assert "<th>STATIC ROUTES</th>" in body
    assert "<th>WEBAPP</th>" not in body
    # the row template renders the routes with the full-tunnel fallback
    assert 's.static_routes ? s.static_routes : "full-tunnel"' in body
