FROM python:3.11-slim-bookworm

# The fleet API drives the HOST docker daemon through its CLI:
# mount /var/run/docker.sock (see deploy/docker/compose.yml).
# docker.io on Debian ships the CLI but NOT the compose v2 plugin —
# the fleet's whole lifecycle runs through `docker compose …`, so the
# plugin is installed from the pinned upstream release. (The systemd
# deploy needs none of this: the host already has the full CLI.)
ARG DOCKER_COMPOSE_VERSION=v2.29.7
RUN apt-get update && apt-get install -y --no-install-recommends \
    docker.io \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/lib/docker/cli-plugins \
    && curl -fsSL \
       "https://github.com/docker/compose/releases/download/${DOCKER_COMPOSE_VERSION}/docker-compose-linux-$(dpkg --print-architecture)" \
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
