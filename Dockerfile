# Two images from one file: `honeypot` (what a real server runs) and `attacker` (the simulation only).
ARG PYTHON_IMAGE=python:3.13-slim

FROM ${PYTHON_IMAGE} AS base
WORKDIR /app
COPY requirements.txt requirements-sim.txt ./
# The optional "ca" secret is only for build machines behind a TLS-inspecting proxy.
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then CERT="--cert /run/secrets/ca"; fi; \
    pip install --no-cache-dir $CERT -r requirements.txt \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin honeypot
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

FROM base AS honeypot
COPY honeypot ./honeypot
RUN mkdir /data && chown 10001 /data
USER 10001
EXPOSE 2222 2323 8080
CMD ["python", "-m", "honeypot"]

FROM base AS attacker
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then CERT="--cert /run/secrets/ca"; fi; \
    pip install --no-cache-dir $CERT -r requirements-sim.txt
COPY attacks ./attacks
USER 10001
ENTRYPOINT ["python", "-m", "attacks.simulate"]
