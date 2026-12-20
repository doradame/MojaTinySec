FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
        bsdutils=1:2.38.1-5+deb12u4 \
        libblkid1=2.38.1-5+deb12u4 \
        libc-bin=2.36-9+deb12u15 \
        libc6=2.36-9+deb12u15 \
        libmount1=2.38.1-5+deb12u4 \
        libpam-modules=1.5.2-6+deb12u3 \
        libpam-modules-bin=1.5.2-6+deb12u3 \
        libpam-runtime=1.5.2-6+deb12u3 \
        libpam0g=1.5.2-6+deb12u3 \
        libsmartcols1=2.38.1-5+deb12u4 \
        libuuid1=2.38.1-5+deb12u4 \
        libzstd1=1.5.4+dfsg2-5+deb12u1 \
        mount=2.38.1-5+deb12u4 \
        util-linux=2.38.1-5+deb12u4 \
        util-linux-extra=2.38.1-5+deb12u4 \
        zlib1g=1:1.2.13.dfsg-1+deb12u1 \
    && rm -rf /var/lib/apt/lists/*

# IPinfo Lite reader for the coordinator only. Linux CPython 3.12 amd64 and arm64 wheels.
RUN case "$(dpkg --print-architecture)" in amd64|arm64) echo 'maxminddb==3.3.0 --hash=sha256:5cefe4162a1a61dc4a9e2b9dccfe24bc6e5e5f49f713f6d4fcb062bdba1bb326 --hash=sha256:467dbdc1057ef3654d67caf5786aefca06875601620d9b82b431863d95caf29b' | python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --require-hashes -r /dev/stdin ;; esac

WORKDIR /opt/mojatinysec
COPY mojatinysec_egress/*.py mojatinysec_egress/world.json mojatinysec_egress/traffic.js mojatinysec_egress/traffic.css ./mojatinysec_egress/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY mojatinysec.py mojatinysec_common.py mojatinysec_coordinator.py mojatinysec_fleet.py mojatinysec_http.py mojatinysec_engine.py mojatinysec_files.py mojatinysec_watchdog.py mojatinysec_mcp.py mojatinysec_shadow.py mojatinysec_response.py mojatinysec_pulse.py mojatinysec_console.py mojatinysec_guide.py mojatinysec_access.py mojatinysec_invites.py mojatinysec_services.py mojatinysec_inspector.py mojatinysec_integrations.py mojatinysec_ipinfo.py ./
USER 10001:10001

ENTRYPOINT ["python3", "/opt/mojatinysec/mojatinysec.py", "fleet"]
