FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

# Keep distro-provided modules with their native Python interpreter.
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-argon2 python3-yaml ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY examples/fleet-sso/add-user.py examples/fleet-sso/invitations.py examples/fleet-sso/fleet_mail.py ./
USER 10003:10003
ENTRYPOINT ["/usr/bin/python3", "-I", "-B", "-u", "-c", "import runpy,sys; sys.path.insert(0,'/app'); runpy.run_module('invitations',run_name='__main__')"]
