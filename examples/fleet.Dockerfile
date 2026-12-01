FROM python:3.12-slim-bookworm

WORKDIR /opt/mojatinysec
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY mojatinysec.py mojatinysec_fleet.py mojatinysec_http.py ./
USER 10001:10001

ENTRYPOINT ["python3", "/opt/mojatinysec/mojatinysec.py", "fleet"]
