# MikroTik dashboard — tiny single-container build (works on Pi Zero 2 W and up).
# All mutable state (config.json, auth.json, history*.db) lives under $DASH_BASE,
# so the container is stateless as long as /data is a volume.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 DASH_BASE=/data
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# app code only — never bake config.json/auth.json/databases into the image
COPY server.py .
COPY healthcheck.py .
COPY static/ static/

RUN useradd -r -u 1000 dash && mkdir -p /data && chown 1000:1000 /data
# Runs as root inside the container (standard for home dashboards): host bind
# mounts created by Portainer/root stay writable without manual chown.
# Prefer dropping privileges? keep `user: "1000:1000"` in compose and chown the folder.
EXPOSE 8899

# healthcheck.py tries https first, then http — see its docstring. The old inline
# http-only check would mark a TLS-only container unhealthy and restart-loop it.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["python", "/app/healthcheck.py"]

CMD ["python", "server.py", "--port", "8899"]
