FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# Keep distro-provided modules with their native Python interpreter.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
    && apt-get install -y --no-install-recommends python3-argon2 python3-yaml ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY examples/fleet-sso/add-user.py examples/fleet-sso/invitations.py examples/fleet-sso/fleet_mail.py ./
USER 10003:10003
ENTRYPOINT ["/usr/bin/python3", "-B", "-u", "/app/invitations.py"]
