# Verify a release before deployment

For production, choose a release tag and verify it against a release signing key you received through a trusted channel. The signing key and the expected release tag or commit must come from outside the Git checkout being verified. Keep the allowed-signers file outside the checkout, under operator control. An SSH allowed-signers entry contains a principal and its public key. [Git SSH signature verification](https://git-scm.com/docs/git-config#Documentation/git-config.txt-gpgsshallowedSignersFile)

Use the following from the deployment checkout. Replace the sample tag with the release you intend to deploy.

```sh
set -eu
release=vX.Y.Z
signers=/etc/mojatinysec/release-signers
git fetch origin "refs/tags/$release"
tag_object=$(git rev-parse --verify 'FETCH_HEAD^{tag}')
git -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$tag_object"
test "$(git cat-file tag "$tag_object" | sed -n '3s/^tag //p')" = "$release"
commit=$(git rev-parse --verify "$tag_object^{commit}")
printf 'Verified release %s at %s\n' "$release" "$commit"
deployment=$(mktemp -d)
git archive --format=tar --output="$deployment/source.tar" "$commit"
tar -xf "$deployment/source.tar" -C "$deployment"
rm "$deployment/source.tar"
```

Inspect the archived files and record the commit before running the installer from `$deployment`. For Compose, keep the deployment's original project name, env-file and persistent mounts. Resolve relative paths before switching to an archived tree. Validate the candidate with the same configuration as the live deployment. Keep the previous verified commit or built image for rollback. If you have an expected commit from the operator, compare it with `$commit` before using the archive.

Maintainers can create a signed annotated tag after verifying the checks for its commit. Use a dedicated release signing key whose public key has already been shared with operators, then publish the tag and commit ID. An example signing command follows.

```sh
git -c gpg.format=ssh -c user.signingkey=/private/release-signing-key \
  tag -s vX.Y.Z -m 'MojaTinySec vX.Y.Z' COMMIT
```

An existing installation can keep its current development rollout procedure until it adopts signed releases. Deployments configured to require signed releases should keep the last verified build when verification fails or when no signed release is available.

## Maintain the release checks

The security workflow runs the test suite, checks tracked Git history with redacted Gitleaks output, runs Python CodeQL, and produces CycloneDX SBOMs and Trivy vulnerability results for the coordinator, Caddy, and Authelia images. It also starts the built SSO profile on loopback and checks the read-only Authelia startup, browser redirect, probe enrollment, and probe sync during an Authelia outage. Use GitHub branch rules to require the checks and review changes to installers, workflows and image references. Protect maintainer accounts with MFA and give publication privileges only to the release maintainers. [GitHub Actions security guidance](https://docs.github.com/en/actions/reference/security/secure-use)

The container references pin multi-platform manifest digests. Review upstream releases and refresh the pins when security patches become available. Verify the digest from the upstream registry for each chosen tag, run the image checks, and test the deployment profile on a representative host before releasing the change. Review the SBOMs alongside the deployed build and container IDs. [Docker build best practices](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions)

The coordinator Dockerfile also pins Debian security revisions for selected packages when fixes arrive ahead of the next upstream Python image. Review those pins when changing the base digest. Update them to versions published in signed Debian package indexes if the pinned packages are superseded. [Debian security tracker](https://security-tracker.debian.org/tracker/)

The bundled SSO profile builds the upstream Caddy and Authelia releases with a patched Go toolchain and a pinned `golang.org/x/net`. Go verifies the release modules against its checksum database, and each Dockerfile also checks the expected module checksum. The Authelia frontend uses its upstream frozen lockfile and a checksum-pinned pnpm distribution. The Caddy runtime installs selected security revisions from signed Alpine package indexes. Refresh these pins together and verify the resulting image scan and SSO login whenever an upstream release or Alpine security revision supersedes them. [Go release history](https://go.dev/doc/devel/release) · [Alpine security tracker](https://security.alpinelinux.org/)

Authelia uses a separate pinned upstream base for OS updates between application releases. Its Chisel filesystem omits the Ubuntu package database. The image scan covers the Authelia Go binary. For the base, check the installed library revisions against the Ubuntu security notices when updating the digest. The current base contains Ubuntu glibc `2.43-2ubuntu2.7`. [Authelia base image](https://github.com/authelia/baseimage) · [Ubuntu glibc security notice](https://ubuntu.com/security/notices/USN-9065-1)
