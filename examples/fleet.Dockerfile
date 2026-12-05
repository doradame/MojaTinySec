FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

WORKDIR /opt/mojatinysec
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY mojatinysec.py mojatinysec_fleet.py mojatinysec_http.py mojatinysec_engine.py ./
USER 10001:10001

ENTRYPOINT ["python3", "/opt/mojatinysec/mojatinysec.py", "fleet"]
