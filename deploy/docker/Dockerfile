FROM python:3.11-slim-bookworm

# The fleet API drives the HOST docker daemon through its CLI:
# mount /var/run/docker.sock (see deploy/docker/compose.yml).
# docker.io on Debian ships the CLI but NOT the compose v2 plugin —
# the fleet's whole lifecycle runs through `docker compose …`, so the
# plugin is installed from the pinned upstream release. (The systemd
# deploy needs none of this: the host already has the full CLI.)
#
# Asset naming is GOARCH (x86_64/aarch64), NOT Debian arch (amd64/arm64)
# — dpkg --print-architecture fed straight into the URL 404s.
ARG DOCKER_COMPOSE_VERSION=v2.29.7
RUN apt-get update && apt-get install -y --no-install-recommends \
    docker.io \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && arch="$(dpkg --print-architecture)" \
    && case "$arch" in \
         amd64) compose_arch="x86_64" ;; \
         arm64) compose_arch="aarch64" ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && mkdir -p /usr/local/lib/docker/cli-plugins \
    && curl -fsSL \
       "https://github.com/docker/compose/releases/download/${DOCKER_COMPOSE_VERSION}/docker-compose-linux-${compose_arch}" \
       -o /usr/local/lib/docker/cli-plugins/docker-compose \
    && chmod +x /usr/local/lib/docker/cli-plugins/docker-compose \
    && docker compose version

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY fleet/ fleet/

ENV PYTHONUNBUFFERED=1
EXPOSE 8400
CMD ["gunicorn", "--bind", "0.0.0.0:8400", "--workers", "2", \
     "fleet.app:create_app()"]
