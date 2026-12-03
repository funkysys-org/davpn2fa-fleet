FROM python:3.11-slim-bookworm

# The fleet API drives the HOST docker daemon through its CLI:
# mount /var/run/docker.sock (see deploy/docker/compose.yml). The
# daemon packages come along in the apt dependency chain — the
# container only ever uses the client side.
RUN apt-get update && apt-get install -y --no-install-recommends \
    docker.io \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY fleet/ fleet/

ENV PYTHONUNBUFFERED=1
EXPOSE 8400
CMD ["gunicorn", "--bind", "0.0.0.0:8400", "--workers", "2", \
     "fleet.app:create_app()"]
