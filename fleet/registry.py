"""Fleet registry — SQLite source of truth for allocated stacks.

Tracks the three collision-prone resources of a multi-tenant davpn2fa
host: the compose project name, the two host ports (VPN UDP + admin UI)
and the tunnel subnet octet (10.<octet>.0.0/24 — two OpenVPN servers on
one host must never share a tunnel network). Allocation is next-free
with per-tenant override possible later; the cap keeps the host from
becoming a stack farm.
"""

import os
import sqlite3
import threading

MAX_STACKS = 20
VPN_PORT_BASE = 11941   # 1194 collides with the classic first install
WEB_PORT_BASE = 18081
SUBNET_OCTET_BASE = 8   # 10.8.0.0/24, 10.9.0.0/24, ...

NAME_RE = r"^[a-z0-9][a-z0-9-]{2,23}$"  # 3..24, dns-safe, no leading -

_lock = threading.Lock()


def connect(data_dir: str) -> sqlite3.Connection:
    os.makedirs(data_dir, exist_ok=True)
    conn = sqlite3.connect(os.path.join(data_dir, "fleet.sqlite"))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    _ensure_schema(conn)
    # legacy registries (pre-webapp flag): the column is added with
    # DEFAULT 1 — every existing stack has the admin UI
    cur = conn.execute("PRAGMA table_info(stacks)")
    cols = [r[1] for r in cur.fetchall()]
    if "webapp" not in cols:
        with conn:
            conn.execute(
                "ALTER TABLE stacks ADD COLUMN webapp INTEGER NOT NULL DEFAULT 1"
            )
    if "last_error" not in cols:
        with conn:
            conn.execute("ALTER TABLE stacks ADD COLUMN last_error TEXT")
    if "creds_revealed" not in cols:
        with conn:
            conn.execute(
                "ALTER TABLE stacks ADD COLUMN "
                "creds_revealed INTEGER NOT NULL DEFAULT 0"
            )
    if "max_users" not in cols:
        with conn:
            conn.execute(
                "ALTER TABLE stacks ADD COLUMN max_users INTEGER"
            )
    return conn


def _ensure_schema(conn):
    conn.execute(
        """CREATE TABLE IF NOT EXISTS stacks (
               name        TEXT PRIMARY KEY,
               vpn_port    INTEGER NOT NULL UNIQUE,
               web_port    INTEGER NOT NULL UNIQUE,
               subnet_n    INTEGER NOT NULL UNIQUE,
               created_at  TEXT NOT NULL,
               status      TEXT NOT NULL DEFAULT 'created',
               webapp      INTEGER NOT NULL DEFAULT 1,
               last_error  TEXT,
               creds_revealed INTEGER NOT NULL DEFAULT 0,
               max_users   INTEGER
           )"""
    )
    conn.commit()


def validate_name(name: str) -> str:
    import re

    if not isinstance(name, str) or not re.fullmatch(NAME_RE, name or ""):
        raise ValueError("name must match [a-z0-9-]{3,24} (dns-safe)")
    return name


def allocate(conn, name: str, with_webapp: bool = True,
             max_users: int | None = None):
    """Reserve the next free (vpn_port, web_port, subnet) for a new stack.
    Raises RuntimeError when the host cap is reached. web_port is always
    allocated (bookkeeping) but only USED when with_webapp — the tenant
    compose simply doesn't map it."""
    with _lock, conn:
        n = conn.execute("SELECT count(*) FROM stacks").fetchone()[0]
        if n >= MAX_STACKS:
            raise RuntimeError(f"fleet cap reached ({MAX_STACKS} stacks)")
        if conn.execute(
            "SELECT 1 FROM stacks WHERE name = ?", (name,)
        ).fetchone():
            raise RuntimeError(f"stack '{name}' already exists")
        used_vpn = {r[0] for r in conn.execute("SELECT vpn_port FROM stacks")}
        used_web = {r[0] for r in conn.execute("SELECT web_port FROM stacks")}
        used_sub = {r[0] for r in conn.execute("SELECT subnet_n FROM stacks")}
        vpn = next(p for p in range(VPN_PORT_BASE, VPN_PORT_BASE + 1000)
                   if p not in used_vpn)
        web = next(p for p in range(WEB_PORT_BASE, WEB_PORT_BASE + 1000)
                   if p not in used_web)
        sub = next(o for o in range(SUBNET_OCTET_BASE, SUBNET_OCTET_BASE + 240)
                   if o not in used_sub)
        conn.execute(
            """INSERT INTO stacks (name, vpn_port, web_port, subnet_n,
                                   created_at, status, webapp, max_users)
               VALUES (?, ?, ?, ?, datetime('now'), 'created', ?, ?)""",
            (
                name, vpn, web, sub, 1 if with_webapp else 0, max_users
            ),
        )
    return {
        "name": name, "vpn_port": vpn, "web_port": web, "subnet_n": sub,
        "webapp": bool(with_webapp), "max_users": max_users,
    }


def get(conn, name: str):
    row = conn.execute(
        "SELECT * FROM stacks WHERE name = ?", (name,)
    ).fetchone()
    return dict(row) if row else None


def set_status(conn, name: str, status: str, last_error: str = None):
    with conn:
        conn.execute(
            "UPDATE stacks SET status = ?, last_error = ? WHERE name = ?",
            (status, last_error, name),
        )


def mark_credentials_revealed(conn, name: str):
    with conn:
        conn.execute(
            "UPDATE stacks SET creds_revealed = 1 WHERE name = ?", (name,)
        )


def set_max_users(conn, name: str, max_users: int):
    with conn:
        conn.execute(
            "UPDATE stacks SET max_users = ? WHERE name = ?",
            (max_users, name),
        )


def delete(conn, name: str):
    with conn:
        conn.execute("DELETE FROM stacks WHERE name = ?", (name,))


def list_all(conn):
    return [
        dict(r) for r in conn.execute(
            "SELECT * FROM stacks ORDER BY created_at"
        )
    ]
