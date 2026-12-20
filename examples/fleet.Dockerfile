FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

# CPython 3.13 amd64 and arm64 wheels. Verify the provider during the build.
COPY examples/fleet-requirements.txt /tmp/fleet-requirements.txt
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --require-hashes -r /tmp/fleet-requirements.txt \
    && python3 -m pip check \
    && python3 -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && python3 -c 'from cryptography.hazmat.primitives.asymmetric import mldsa; mldsa.MLDSA65PrivateKey.generate()'

WORKDIR /opt/mojatinysec
COPY mojatinysec_egress/*.py mojatinysec_egress/world.json mojatinysec_egress/traffic.js mojatinysec_egress/traffic.css ./mojatinysec_egress/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY examples/config.json examples/fleet-probe-rules.json ./examples/
COPY mojatinysec_pq.py mojatinysec_rules.py mojatinysec.py mojatinysec_common.py mojatinysec_coordinator.py mojatinysec_fleet.py mojatinysec_http.py mojatinysec_engine.py mojatinysec_files.py mojatinysec_watchdog.py mojatinysec_mcp.py mojatinysec_shadow.py mojatinysec_response.py mojatinysec_pulse.py mojatinysec_console.py mojatinysec_guide.py mojatinysec_access.py mojatinysec_invites.py mojatinysec_services.py mojatinysec_inspector.py mojatinysec_integrations.py mojatinysec_ipinfo.py ./
USER 10001:10001

ENTRYPOINT ["python3", "/opt/mojatinysec/mojatinysec.py", "fleet"]
