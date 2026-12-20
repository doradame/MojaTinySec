# Verify a release before deployment

For production, choose a release tag and verify it against a release signing key you received through a trusted channel. The signing key and the expected release tag or commit must come from outside the Git checkout being verified. Keep the allowed-signers file outside the checkout, under operator control. An SSH allowed-signers entry contains a principal and its public key. [Git SSH signature verification](https://git-scm.com/docs/git-config#Documentation/git-config.txt-gpgsshallowedSignersFile)

## Prepare a signed upgrade

Use the `mojatinysec-prepare-release` command from your existing trusted installation. It verifies the requested SSH-signed Git tag in a private repository and writes `source/` and `release.json` into a new private directory. The deployment tree preserves the signed source files by disabling Git's archive exclusions and substitutions. Use Git 2.34 or later and OpenSSH's `ssh-keygen` (`sudo apt install git openssh-client` on Debian or Ubuntu). [Git archive attributes](https://git-scm.com/docs/git-archive#_attributes)

```sh
release=vX.Y.Z
signers=/etc/mojatinysec/release-signers
deployment=$(mojatinysec-prepare-release --tag "$release" --signers "$signers")
```

If the release channel publishes a full commit ID, pass it with `--commit` to require both the signature and the expected commit. Use `--directory` to prepare a copy under an operator-owned directory you retain across reboots. Stop the upgrade if the command fails and keep the last verified build when no signed release is available.

Validate the candidate using the existing deployment configuration. For Compose, use the bundle files in `$deployment/source` and the original project name, environment file, overrides and persistent mounts. Resolve deployment-specific relative paths to their original locations before starting Compose. Keep `release.json` with the deployment record and record the running coordinator build and image IDs after the upgrade. Retain the previous verified source or images with their matching configuration for rollback. [Upgrade an existing deployment](../.agents/skills/mojatinysec-install/references/upgrade.md)

## Native host profiles

Choose the smallest role that covers the requested work. Use `mojatinysec --profile` on the installed host. A source checkout and the Compose coordinator both contain the full module set.

| Profile | Native files and behavior |
| --- | --- |
| `standalone` | Default on a new host. Local protections and diagnostics, including local service and TLS inventory. No Fleet transport, publication timer, HTTP server, console or Inspector client. An enabled Fleet configuration fails validation with an upgrade hint. |
| `probe` | Adds Fleet enrollment, sync and the optional service report units. Joining still requires an invitation. |
| `coordinator` | Includes both smaller profiles and adds the coordinator, native service unit, dashboard, Inspector client, MCP and Shadow tools. Private MojaAgent and the Egress extension are separate installations. |

For a signed installation add `--profile probe` or `--profile coordinator` to **the install step only**. Omit the option for a new standalone host or a routine upgrade. In a development checkout the same options apply to `sudo ./install.sh`. Profiles select files. They never enroll a node, start a service or enable a timer. After a promotion, validate the actual policy and restart the affected service before using the added features.

Automatic selection preserves existing stock components, including legacy full installations. A host that still has the old coordinator files reports `coordinator` even if it runs only the local service. Check the running units and configuration independently. The installer refuses a smaller profile when higher-role files exist. To reduce a legacy package, stage a clean installation with the intended profile and the backed-up local policy, feeds and overrides. Confirm local decisions and management access before retiring the old deployment. Do not remove individual modules on a live installation.

Build fingerprints cover the runtime modules present in that profile. Compare builds within the same profile. For different roles compare the signed tag and commit, then check negotiated capabilities. The verifier checks the installed subset against a private copy of that subset, records required and excluded paths, and flags unexpected higher-role files. Failed promotions restore the previous stock files and receipt.

## Install a signed host release

For the first upgrade to a profiled release, check the installed verifier's `--help` for `--profile`. If it is missing, follow [Upgrade from an older verifier](#upgrade-from-an-older-verifier) before installing.

After validating the candidate, use `--install` on a host with a trusted verifier that supports this option. Pass the same expected tag and signers file used in preparation. Include `--commit "$commit"` when you have the full expected commit ID. The verifier fetches the tag again, checks the signature and prepares the source in a private directory owned by root before running the installer.

```sh
sudo /usr/local/sbin/mojatinysec-prepare-release --install --tag "$release" --signers "$signers"
sudo /usr/local/sbin/mojatinysec-prepare-release --verify-installed
mojatinysec --profile  # on profiled releases
mojatinysec --version
```

The root-only record at `/usr/local/share/mojatinysec/last-verified-release.json` identifies the last successful verified installation. It includes the tag, commit and installed build. Releases with a host file list also record the SHA-256 digests and modes of the stock files placed by `install.sh`. This includes the executable, Python modules, verifier, shipped systemd units and updater. The installer uses the same [host file list](../examples/host-install.files) to place those files.

`--verify-installed` compares the recorded contents, permissions and ownership with the files on disk without executing them. It reports changed paths and exits with status 1 for a mismatch or for an older record without the file list. The local result relies on the root-owned record from the verified installation. Review local policy, optional files installed separately, systemd overrides and the running service through the upgrade workflow.

For a release with a host file list, an installer error, verification mismatch, or controlled interruption triggers restoration of the previous stock files and receipt. Stock files added by that attempt are removed. The installer keeps the local policy and drop-ins outside the stock file list. If restoration is incomplete, the error shows the remaining issues and the path to the private backup. A forced kill or power loss can interrupt this recovery. Check the installed files before a restart if the upgrade was interrupted.

For an explicit rollback, select the previous trusted tag and commit and use the same verified installation procedure and matching deployment configuration. Releases without a host file list use the older install and rollback workflow. Use the older-verifier procedure when your installed helper can prepare a release. Use the first-install verification procedure when the helper is unavailable.

### Upgrade from an older verifier

If the trusted verifier can prepare a release but lacks the candidate's file inventory or profile support, prepare the candidate in a private directory from a root login shell. Use the verifier inside the verified source to install the candidate and create the file inventory record. Pass the same expected tag, signers file and full commit ID, when available, to both steps.

```sh
(
  set -eu
  stage=$(mktemp -d /tmp/mojatinysec-bootstrap.XXXXXX)
  trap 'rm -rf -- "$stage"' EXIT
  deployment=$(/usr/local/sbin/mojatinysec-prepare-release \
    --tag "$release" --signers "$signers" --directory "$stage")
  "$deployment/source/examples/prepare-release" --install --tag "$release" --signers "$signers"
)
sudo /usr/local/sbin/mojatinysec-prepare-release --verify-installed
```

## Verify the first signed installation

If the trusted verifier is unavailable, use system Git in a clean login shell. Choose the expected release tag, keep the signers file outside the new repository, and verify the tag before extracting and running the source. When you have the full expected commit ID, set `expected_commit` in the block below.

```sh
(
  set -eu
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
  release=vX.Y.Z
  signers=/path/to/trusted/release-signers
  expected_commit=
  git check-ref-format "refs/tags/$release"
  deployment=$(mktemp -d)
  repo="$deployment/repo"
  git init --bare --template= "$repo"
  git -C "$repo" -c fetch.fsckObjects=true fetch --no-tags --no-recurse-submodules --depth=1 \
    https://github.com/doradame/MojaTinySec.git "refs/tags/$release"
  tag_object=$(git -C "$repo" rev-parse --verify 'FETCH_HEAD^{tag}')
  git -C "$repo" -c gpg.ssh.allowedSignersFile="$signers" -c gpg.ssh.program=/usr/bin/ssh-keygen \
    -c gpg.openpgp.program=/bin/false -c gpg.x509.program=/bin/false verify-tag "$tag_object"
  test "$(git -C "$repo" cat-file tag "$tag_object" | sed -n '2p')" = 'type commit'
  test "$(git -C "$repo" cat-file tag "$tag_object" | sed -n '3p')" = "tag $release"
  commit=$(git -C "$repo" rev-parse --verify "$tag_object^{commit}")
  test -z "$expected_commit" || test "$commit" = "$expected_commit"
  mkdir -p "$deployment/source" "$repo/info"
  printf '%s\n' '* -export-ignore -export-subst' > "$repo/info/attributes"
  git -C "$repo" -c tar.umask=0022 archive --format=tar --output="$deployment/source.tar" "$commit"
  tar -xf "$deployment/source.tar" -C "$deployment/source" --no-same-owner --same-permissions
  printf 'Verified %s at %s\nSource: %s\n' "$release" "$commit" "$deployment/source"
)
```

Record the printed tag and commit. For a first native installation, perform verification in a root login shell. If the verifier in the prepared source supports host file verification, use its `--install` mode with the verified tag, commit and signers file. Otherwise run `./install.sh` from the generated private `source/` directory and retain the recorded tag and commit. For Compose, use the prepared source with the deployment settings described above. The host installer makes the verifier available for subsequent upgrades.

## Sign a release

Before tagging `v0.3.0`, update the development version in `mojatinysec_common.py` to the stable version `0.3.0` and verify the CLI and Fleet identities from the exact candidate commit. Keep the RC fingerprint during development.

Maintainers can create a signed annotated tag after verifying the checks for its commit. Use a dedicated release signing key whose public key has already been shared with operators, then publish the tag and commit ID. An example signing command follows.

```sh
git -c gpg.format=ssh -c user.signingkey=/private/release-signing-key \
  tag -s vX.Y.Z -m 'MojaTinySec vX.Y.Z' COMMIT
```

## Maintain the release checks

The security workflow runs the test suite, checks tracked Git history with redacted Gitleaks output, runs Python CodeQL, and produces CycloneDX SBOMs and Trivy vulnerability results for the coordinator, Caddy, and Authelia images. It also starts the built SSO profile on loopback and checks read-only Authelia startup, two-factor dashboard access and concurrent syncs from ten probes using both the original and extended payloads. The smoke test repeats those syncs during an Authelia outage and after recovery. Protect maintainer accounts with MFA and give publication privileges only to the release maintainers. [GitHub Actions security guidance](https://docs.github.com/en/actions/reference/security/secure-use)

After the workflow has a successful pull request run, require these five checks from GitHub Actions on `main`: `tests`, `kernel`, `secrets`, `codeql`, and `images`. Use branch rules to require pull requests and review changes to installers, workflows, and image references. Verify that the rules are active for `main` and that the candidate commit passes all five jobs before signing a release. Record the workflow run URL and commit alongside the signed tag. [Required checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-status-checks-to-pass-before-merging) · [Check eligibility](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)

The container references pin multi-platform manifest digests. Review upstream releases and refresh the pins when security patches become available. Verify the digest from the upstream registry for each chosen tag, run the image checks, and test the deployment profile on a representative host before releasing the change. Review the SBOMs alongside the deployed build and container IDs. [Docker build best practices](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions)

The coordinator Dockerfile also pins Debian security revisions for selected packages when fixes arrive ahead of the next upstream Python image. Review those pins when changing the base digest. Update them to versions published in signed Debian package indexes if the pinned packages are superseded. [Debian security tracker](https://security-tracker.debian.org/tracker/)

The bundled SSO profile builds the upstream Caddy and Authelia releases with a patched Go toolchain and pins for `golang.org/x/net` and `github.com/klauspost/compress`. Go verifies the release modules against its checksum database. Each Dockerfile checks the upstream module checksum and confirms both dependency versions in the built binary. The Authelia frontend uses its upstream frozen lockfile and a checksum-pinned pnpm distribution. The Caddy runtime installs selected security revisions from signed Alpine package indexes. Refresh these pins together and verify the resulting image scan and SSO login whenever an upstream release or Alpine security revision supersedes them. [Go release history](https://go.dev/doc/devel/release) · [Alpine security tracker](https://security.alpinelinux.org/)

Authelia uses a pinned Ubuntu 26.04 base and installs its runtime packages from signed Ubuntu indexes. It retains the package database so Trivy can inventory and check the Ubuntu libraries alongside the Authelia Go binary. The image check requires both glibc and OpenSSL in the Authelia SBOM. The launch helper and scripts come from the pinned upstream Authelia image. [Trivy OS coverage](https://trivy.dev/docs/latest/coverage/os/) · [Ubuntu security notices](https://ubuntu.com/security/notices)

## Optional files

Check `optional_unverified` in the release preparation report. An installed Egress extension or local BPF object requires separate provenance checks. Record its origin and digest, verify the matching build and retain a private rollback copy before installing. The signed core manifest covers only the files it lists. Follow the [paired upgrade procedure](egress.md) for isolated workers.
