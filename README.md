# davpn2fa-fleet

A control-plane API that runs **N isolated davpn2fa stacks on one
server** — each with its own VPN port, admin UI port and tunnel subnet —
and manages their users from a single authenticated surface.

Pairs with [funkysys-org/davpn2fa](https://github.com/funkysys-org/davpn2fa):
the tenant compose pulls the published multi-arch images from GHCR, so
provisioning never builds anything.

```
FLEET API ── registry (SQLite: names, ports, subnets, status)
   │  docker compose -p <tenant> …
   ├── stack "alfa":   openvpn :11941/udp · admin UI :18081 · 10.8.0.0/24
   ├── stack "beta":   openvpn :11942/udp · admin UI :18082 · 10.9.0.0/24
   └── …cap: 20 stacks (registry-enforced)
```

## Endpoints (Bearer token on everything but /healthz)

| Method | Route | Purpose |
|---|---|---|
| POST | `/stacks` `{name}` | allocate ports+subnet, write tenant compose/.env, `up -d`, **init-pki, restart** — returns admin credentials **once** |
| GET | `/stacks` · `/stacks/<name>` | list / detail (status, ports, subnet) |
| POST | `/stacks/<name>/start · /stop · /restart` | lifecycle |
| POST | `/stacks/<name>/update` | `compose pull` + `up -d` (fresh GHCR images) |
| POST | `/stacks/<name>/max_users` `{max_users}` | update an existing stack's VPN user quota |
| DELETE | `/stacks/<name>?purge=true` | remove (purge **deletes volumes — irreversible**) |
| POST | `/stacks/<name>/users` `{username, totp}` | `add-user` |
| GET | `/stacks/<name>/users` | `list-users --json` |
| DELETE | `/stacks/<name>/users/<username>` | `revoke-user` |
| GET | `/stacks/<name>/users/<username>/qr.png` | TOTP QR (PNG + `X-Otpauth-URI`) |
| GET | `/healthz` | open |

## Deploy

Both shapes read the SAME `.env` (copy `.env.example`, set
`FLEET_API_TOKEN` — `python3 -c "import secrets; print(secrets.token_hex(32))"`
— and `OPENVPN_SERVER_IP`, required: without it the fleet refuses to
create stacks).

### Docker compose

```bash
cp .env.example .env && $EDITOR .env
docker compose -f deploy/docker/compose.yml --env-file .env up -d --build
```

The container mounts `/var/run/docker.sock` (root-equivalent by
necessity: the fleet provisions containers) and keeps its registry in
the named volume `fleet-data`. `docker compose logs -f` follows it;
the service is healthchecked on `/healthz`. The API listens on
`127.0.0.1:8400` — TLS reverse proxy in front for remote use.

### Systemd (host-native)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt gunicorn
cp .env.example .env && $EDITOR .env
sudo cp deploy/systemd/davpn2fa-fleet.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now davpn2fa-fleet
```

(The unit assumes the repo at `/opt/davpn2fa-fleet` — adjust paths.
No external database: the registry is local SQLite at
`$FLEET_DATA_DIR`.)

**Non-root service**: the unit can run as a dedicated user with
docker-group rights instead of root — `NET_ADMIN`/`NET_RAW` are
*container* capabilities the daemon grants at creation; the fleet
only needs the docker socket. Setup: `useradd -r -s
/usr/sbin/nologin fleet && usermod -aG docker fleet && chown -R
fleet:fleet /opt/davpn2fa-fleet`, then uncomment `User/Group/
SupplementaryGroups` in the unit. Honest caveat: docker-group
membership is still root-equivalent (a socket client can mount `/`
into a container), so this is process hygiene for the service's own
file access — the real boundary stays loopback + TLS + token.

Operate: `journalctl -u davpn2fa-fleet -f` for logs. After ANY `.env`
change, `sudo systemctl restart davpn2fa-fleet` — the unit reads the
`EnvironmentFile` only at start; verify what the process actually
sees:

```bash
sudo cat /proc/$(systemctl show -p MainPID --value davpn2fa-fleet)/environ \
  | tr '\0' '\n' | grep -E 'FLEET|OPENVPN'
```

## Python compatibility

The fleet runs on the HOST python (systemd venv deploy), so its
dependencies must resolve on whatever the server ships — the only
binary dependency is Pillow, pinned with a FLOOR (`>=10.4.0`, the
first release with Python 3.13 wheels) instead of an exact version.
The containerized deploy pins nothing differently: the same
requirements install fine on the 3.11 image.

## Quick start (systemd)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt gunicorn
cp .env.example .env && $EDITOR .env
sudo cp deploy/systemd/davpn2fa-fleet.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now davpn2fa-fleet
```

(The unit assumes the repo at `/opt/davpn2fa-fleet` — adjust paths.
No external database: the registry is local SQLite.)

## Create a tenant

```bash
curl -X POST http://127.0.0.1:8400/stacks \
     -H "Authorization: Bearer $FLEET_API_TOKEN" \
     -H "Content-Type: application/json" -d '{"name": "alfa"}'
```

The create returns **202 immediately** and provisions in the
background (up → init-pki → restart → CA verification); the status
walks `provisioning → running | error` in `GET /stacks/<name>`, the
live output streams into `GET /stacks/<name>/provision`, and the
show-once admin credentials are fetched from
`GET /stacks/<name>/credentials` **once** (plaintext deleted at first
fetch). `FLEET_INIT_PKI_TIMEOUT` (default 1800s) is the init-pki
budget — an overrun marks the stack `error` with the captured output.
`FLEET_PROVISION_SYNC=1` restores the first-release inline behaviour
(request holds, credentials in the response).

Then manage users of that stack through the same API — every call is
`docker compose -p <tenant> exec -T openvpn <verb>`, the same verbs as
the davpn2fa CLI, validated at the edge (usernames `[a-zA-Z0-9_-]{1,32}`,
argv-only, no shell).

Optional create-time `env` passthrough includes `MAX_VPN_USERS`
(`0` = unlimited). It is written to the tenant `.env` and injected into
**both** the openvpn and webapp containers, so the CLI and the webapp
enforce the same quota. The count includes valid and expired
certificates; revoked certificates do not occupy a slot.

New tenant compose files also pass `OPENVPN_SERVER_IP` (rendered from
`SERVER_IP`) to the webapp service. Existing stack compose files are
snapshots: this template change applies to newly created stacks only.

The create API also accepts a first-class `max_users` integer
(`0` = unlimited), documented in Swagger and exposed by the console's
**Max VPN users** field. It is persisted on the stack and shown in the
stack list; when both `max_users` and `env.MAX_VPN_USERS` are supplied
they must match. The list reads the tenant `.env` live, so a manual
quota change is reflected without a registry write.

For an existing **running** stack, `POST /stacks/<name>/max_users`
with `{"max_users": N}` updates the tenant `.env` and registry, then
runs `compose up -d` to apply it — no image pull, no volume changes.
The response is `{"name", "max_users", "status": "updated"}`. Invalid
values are rejected, stopped stacks answer 409, and the containers
restart briefly; PKI, users and TOTP seeds are preserved.

## Change a running stack's env (manual)

Stack env is set at create time and the fleet has no generic "edit
env" endpoint — by design for now. To change a passthrough value (e.g.
`OPENVPN_STATIC_ROUTES`) on a stack that already exists:

```bash
sudoedit /opt/davpn2fa-fleet/data/stacks/<name>/.env
#   OPENVPN_STATIC_ROUTES='10.30.0.0/16,192.168.9.0/24'
docker compose -p <name> \
  --project-directory /opt/davpn2fa-fleet/data/stacks/<name> up -d
```

`up -d` detects the changed environment and recreates the openvpn
container; its entrypoint regenerates `server.conf` with the new
pushed routes. What you do NOT need to redo:

- **No certificates** — the PKI is untouched by env changes.
- **No profile re-issuance** — client `.ovpn` files carry no routes;
  routes are *pushed* by the server at connect. Clients pick up the
  new routes on their next reconnect (connected clients keep the old
  ones until then).

Behaviour flip worth knowing: an EMPTY `OPENVPN_STATIC_ROUTES` means
full-tunnel (redirect-gateway); a non-empty list means split-tunnel.
Keep tenant `.env` values single-quoted (compose `$`-interpolation).

The same recreate happens with the console's **update** button
(`compose pull` + `up -d`) — it just also pulls the image; use the
plain `up -d` when only the env changed.

## Admin UI bind and a node-local reverse proxy

Tenant admin UI ports bind to `127.0.0.1` by default. A node that runs
a local reverse proxy (for example ProxyWarden) can set:

```bash
FLEET_WEBAPP_BIND_ADDR=0.0.0.0   # or a private IPv4 assigned to the host
```

The value must be a literal IPv4 address; the fleet refuses to boot on
hostnames, `host:port` pairs or empty values. It is read at fleet start
and applies to tenant compose files generated afterwards — existing
stack compose files are not rewritten.

`0.0.0.0` publishes every webapp port on **all** host interfaces. Before
using it, block public access to the webapp range (with the current cap
of 20: TCP `18081`–`18100`) at the provider firewall and/or
`DOCKER-USER`/nftables, for IPv4 and IPv6, and verify the block from an
external host. Docker's NAT can bypass UFW rules. The reverse proxy must
target the host/node address (or the Docker host gateway), never
`0.0.0.0`; when ProxyWarden runs in a bridge container, `127.0.0.1`
means the proxy container itself.

## Security notes

- This API is **root-equivalent**: it drives the docker daemon. Bind it
  to loopback, front it with TLS + access controls, keep the token long.
- Per-tenant admin UIs stay on `127.0.0.1` unless
  `FLEET_WEBAPP_BIND_ADDR` explicitly publishes them elsewhere — same
  posture as davpn2fa.
- Every mutation is scoped to whitelisted verbs; no arbitrary exec.
- The SQLite registry holds allocations and status, never tenant secrets
  (those live in each stack's 0600 `.env`).
- Sealed/multi-tenant isolation is per compose project: separate
  volumes, networks and processes; the only shared thing is the daemon.

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

Unit tests run the whole API against a fake docker runner (asserting the
exact argv choreography); container-level verification happens on the
target server with a real stack (the maintainer's smoke).
